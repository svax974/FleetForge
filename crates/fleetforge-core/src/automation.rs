/*
 * FleetForge
 *
 * Copyright © 2025 Stéphane VAXELAIRE
 * SPDX-License-Identifier: MIT — see LICENSE
 */

//! API d'automatisation : ce qu'un appelant programmatique (AgentHub, poste
//! « Infrastructure Manager ») lit et lance.
//!
//! Chaque entrée est VALIDÉE contre ce que le dépôt déclare réellement — un
//! parc par son nom, un hôte par l'inventaire, un playbook par le dossier des
//! playbooks, une variable par une grammaire fermée. Rien de ce qui arrive ici
//! ne rejoint une ligne de commande sans être passé par l'une de ces portes.

use crate::fault::{fail, Fault, FaultKind};
use crate::model::Fleet;
use crate::models::{AnsibleGroup, AnsibleHost, AnsiblePlaybook};
use anyhow::Result;
use serde::Serialize;
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::time::Duration;

// === Hôtes ===

/// Un hôte tel que l'API d'automatisation le décrit.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct HostSummary {
    pub name: String,
    /// `ansible_host` — vide quand l'entrée n'en déclare pas.
    pub ip: String,
    /// Port SSH (`ansible_port`), `None` = 22.
    pub port: Option<u16>,
    /// Groupes d'inventaire de l'entrée, tous parents confondus.
    pub groups: Vec<String>,
    /// Familles de rôles (`ansible_roles`).
    pub roles: Vec<String>,
    /// Hébergeur (`provider`), `None` quand l'entrée l'a oublié.
    pub provider: Option<String>,
    /// `false` quand l'entrée déclare `monitor: "off"` : machine
    /// volontairement non supervisée, dont une veille (fleet-watch) écarte les
    /// alertes. Même lecture que les rôles (`monitor | string | lower == 'off'`).
    pub monitored: bool,
}

/// `monitor: "off"` sur l'entrée.
fn unmonitored(host: &AnsibleHost) -> bool {
    host.vars
        .get("monitor")
        .and_then(|v| v.as_str())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("off"))
}

/// Groupes qui contiennent chaque hôte, chemin d'ancêtres compris.
fn memberships(groups: &[AnsibleGroup]) -> HashMap<String, Vec<String>> {
    fn walk(groups: &[AnsibleGroup], path: &mut Vec<String>, out: &mut HashMap<String, Vec<String>>) {
        for group in groups {
            path.push(group.name.clone());
            for host in &group.hosts {
                let entry = out.entry(host.name.clone()).or_default();
                for name in path.iter() {
                    if !entry.contains(name) && name != "all" && name != "ungrouped" {
                        entry.push(name.clone());
                    }
                }
            }
            walk(&group.children, path, out);
            path.pop();
        }
    }
    let mut out = HashMap::new();
    walk(groups, &mut Vec::new(), &mut out);
    out
}

pub fn host_summaries(fleet: &Fleet) -> Vec<HostSummary> {
    let groups = memberships(&fleet.groups);
    fleet
        .hosts
        .iter()
        .map(|h| {
            // Le chemin d'ancêtres que porte l'entrée d'abord : le lecteur
            // statique y range l'organisation (`web3c`), qui n'est pas un
            // nœud de l'arbre. Puis les autres groupes où elle figure.
            let mut all: Vec<String> = Vec::new();
            for name in h.groups.iter().chain(groups.get(&h.name).into_iter().flatten()) {
                if !all.contains(name) && name != "all" && name != "ungrouped" {
                    all.push(name.clone());
                }
            }
            HostSummary {
                name: h.name.clone(),
                ip: h.ansible_host.clone(),
                port: h.ansible_port,
                groups: all,
                roles: h.ansible_roles.clone(),
                provider: h.provider.clone(),
                monitored: !unmonitored(h),
            }
        })
        .collect()
}

/// Noms de groupes d'un parc, `all` compris (motif `--limit` légitime).
fn group_names(groups: &[AnsibleGroup], out: &mut BTreeSet<String>) {
    for group in groups {
        out.insert(group.name.clone());
        group_names(&group.children, out);
    }
}

/// `--limit` : chaque élément doit être un hôte ou un groupe du parc.
///
/// Les motifs d'Ansible (`web*`, `!proxy1`, `a:&b`, `a,b`) sont refusés :
/// une cible se nomme, elle ne se devine pas.
pub fn validate_limit(fleet: &Fleet, limit: &[String]) -> Result<()> {
    let mut known: BTreeSet<String> = fleet.hosts.iter().map(|h| h.name.clone()).collect();
    known.extend(fleet.hosts.iter().flat_map(|h| h.groups.iter().cloned()));
    known.insert("all".to_string());
    group_names(&fleet.groups, &mut known);
    let unknown: Vec<&String> = limit.iter().filter(|l| !known.contains(*l)).collect();
    if !unknown.is_empty() {
        return fail(
            FaultKind::UnknownHost,
            format!(
                "--limit hors inventaire du parc {} : {}",
                fleet.inventory_path,
                unknown.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
            ),
        );
    }
    Ok(())
}

/// Hôtes réellement visés par un `--limit` déjà validé ([`validate_limit`]) :
/// un hôte compte pour un, un groupe pour tous ses membres (enfants compris),
/// `all` pour le parc entier. Sert à `max_hosts`.
pub fn count_limit_hosts(fleet: &Fleet, limit: &[String]) -> usize {
    fn members(group: &AnsibleGroup, out: &mut BTreeSet<String>) {
        out.extend(group.hosts.iter().map(|h| h.name.clone()));
        for child in &group.children {
            members(child, out);
        }
    }
    fn find<'a>(groups: &'a [AnsibleGroup], name: &str, out: &mut Vec<&'a AnsibleGroup>) {
        for g in groups {
            if g.name == name {
                out.push(g);
            }
            find(&g.children, name, out);
        }
    }
    let mut hit = BTreeSet::new();
    for target in limit {
        if target == "all" {
            hit.extend(fleet.hosts.iter().map(|h| h.name.clone()));
            continue;
        }
        if fleet.hosts.iter().any(|h| &h.name == target) {
            hit.insert(target.clone());
        }
        let mut nodes = Vec::new();
        find(&fleet.groups, target, &mut nodes);
        nodes.into_iter().for_each(|g| members(g, &mut hit));
        // Le chemin d'ancêtres que porte l'entrée (l'organisation n'est pas un
        // nœud de l'arbre statique).
        hit.extend(fleet.hosts.iter().filter(|h| h.groups.contains(target)).map(|h| h.name.clone()));
    }
    hit.len()
}

// === Identifiants ===

fn is_token(s: &str, max: usize, extra: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphanumeric())
        && s.len() <= max
        && chars.all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
}

/// Un NOM de parc — jamais un chemin de fichier. Le contournement par
/// chemin (`parc::resolve`) reste réservé à l'opérateur.
pub fn validate_parc_name(name: &str) -> Result<()> {
    if !is_token(name, 64, "_.-") {
        return fail(FaultKind::InvalidArgument, format!("nom de parc invalide : {name:?}"));
    }
    Ok(())
}

/// Identifiant de run : il nomme un flux SSE et une entrée du registre.
pub fn validate_run_id(id: &str) -> Result<()> {
    if !is_token(id, 128, "_.:-") {
        return fail(
            FaultKind::InvalidArgument,
            format!("identifiant de run invalide : {id:?} (lettres, chiffres, _ . : -)"),
        );
    }
    Ok(())
}

/// Préfixes de commande que des rôles placent, tels quels, en tête de tâches jouées en root : les remplacer, c'est choisir
/// le programme. Même liste dans `Ansible/scripts/unquoted_check_mode.py` (`RESERVED`), qui n'exige alors pas `| quote`.
const RESERVED_VARS: &[&str] = &["openclaw_as_user"];

/// Variables `-e`.
///
/// Toujours : un nom de variable Ansible valide. En mode `strict` (compte
/// d'automatisation), en plus :
///   • aucune `ansible_*` — elles redéfinissent la connexion et l'élévation
///     (`ansible_ssh_common_args=-o ProxyCommand=…` exécute une commande sur
///     CETTE machine), ni aucune de [`RESERVED_VARS`] ;
///   • aucun délimiteur Jinja — une valeur d'extra-var est rendue par Ansible,
///     `{{ lookup('pipe', …) }}` y exécuterait une commande locale ;
///   • une seule ligne, sans caractère de contrôle (la tabulation exceptée) :
///     un saut de ligne ajoute une directive au fichier qu'un gabarit écrit
///     (unité systemd, sudoers…). Même règle que les valeurs d'AgentHub.
///
/// Ce n'est PAS une protection contre l'injection dans un `shell:` qui
/// interpole la variable sans `| quote` : apostrophes, `;`, `$()` passent.
/// Le compte `check` est tenu plus court ([`is_plain_value`]).
pub fn validate_extra_vars(vars: &HashMap<String, String>, strict: bool) -> Result<()> {
    for (key, value) in vars {
        let identifier = key
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && key.len() <= 128
            && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !identifier {
            return fail(FaultKind::InvalidArgument, format!("nom de variable invalide : {key:?}"));
        }
        if !strict {
            continue;
        }
        if key.to_ascii_lowercase().starts_with("ansible_") || RESERVED_VARS.contains(&key.as_str()) {
            return fail(
                FaultKind::InvalidArgument,
                format!("variable réservée à l'opérateur : {key}"),
            );
        }
        if ["{{", "{%", "{#", "\0"].iter().any(|d| value.contains(d)) || value.len() > 4096 {
            return fail(
                FaultKind::InvalidArgument,
                format!("valeur refusée pour {key} (gabarit Jinja ou trop longue)"),
            );
        }
        if value.chars().any(|c| c.is_ascii_control() && c != '\t') {
            return fail(
                FaultKind::InvalidArgument,
                format!("valeur refusée pour {key} (une seule ligne, sans caractère de contrôle)"),
            );
        }
    }
    Ok(())
}

/// Valeur d'extra-var inerte dans une ligne de commande, quel que soit le
/// guillemet qui l'entoure — ou son absence : `^[A-Za-z0-9][A-Za-z0-9_.,:/@+=-]{0,255}$`.
/// Ni espace, ni apostrophe, ni guillemet, ni `$`, `` ` ``, `;`, `|`, `&`,
/// `<`, `>`, `\`, joker ; jamais en tête un `-` (option) ni un `/` (chemin
/// absolu). Exigée des comptes `check` : leur `--check` exécute pour de vrai
/// les tâches `check_mode: false`, dont des `shell:` qui interpolent sans
/// `| quote`.
pub fn is_plain_value(value: &str) -> bool {
    is_token(value, 256, "_.,:/@+=-")
}

/// Étiquettes (`tags`, `skip_tags`) transmises à Ansible.
pub const MAX_TAGS: usize = 20;

/// `^[A-Za-z0-9_.-]{1,64}$`, au plus [`MAX_TAGS`]. Rendues triées et sans
/// doublon : l'ordre n'a pas de sens pour Ansible, et l'empreinte du check
/// doit l'ignorer.
pub fn validate_tags(tags: &[String], what: &str) -> Result<Vec<String>> {
    if tags.len() > MAX_TAGS {
        return fail(FaultKind::InvalidArgument, format!("{what} : au plus {MAX_TAGS} étiquettes"));
    }
    for tag in tags {
        let valid = (1..=64).contains(&tag.len())
            && tag.chars().all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c));
        if !valid {
            return fail(
                FaultKind::InvalidArgument,
                format!("{what} : étiquette invalide {tag:?} (lettres, chiffres, _ . -, 64 caractères au plus)"),
            );
        }
    }
    let mut sorted: Vec<String> = tags.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    Ok(sorted)
}

/// Motifs `deny_playbooks` : `*` et `?` seulement, sur le nom du fichier.
pub fn validate_glob(pattern: &str) -> Result<()> {
    let valid = (1..=128).contains(&pattern.len())
        && pattern.chars().all(|c| c.is_ascii_alphanumeric() || "_.-*?".contains(c));
    if !valid {
        return fail(
            FaultKind::InvalidArgument,
            format!("motif de playbook invalide {pattern:?} (lettres, chiffres, _ . - * ?)"),
        );
    }
    Ok(())
}

/// Le motif (`*` = toute suite, `?` = un caractère) couvre-t-il tout le texte ?
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pattern.chars().collect(), text.chars().collect());
    let (mut pi, mut ti) = (0, 0);
    let (mut star, mut mark) = (None, 0);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|c| *c == '*')
}

// === Playbooks ===

/// Catégorie d'un playbook, lue dans son nom.
///
/// Ordre des règles : le DESTRUCTIF d'abord (`purge-prometheus` est une purge,
/// pas de la supervision), puis les thèmes transverses, puis le verbe.
pub fn playbook_family(stem: &str) -> &'static str {
    let starts = |p: &str| stem.starts_with(p);
    let has = |p: &str| stem.contains(p);
    if starts("remove-") {
        "remove"
    } else if starts("purge-") {
        "purge"
    } else if has("security") || has("ufw") || has("sshd") {
        "security"
    } else if has("monitoring") || has("prometheus-alerts") || has("exporter") {
        "monitoring"
    } else if has("backup") || starts("restore-") {
        "backup"
    } else if starts("deploy-") || starts("install-") {
        "deploy"
    } else if starts("update-") {
        "update"
    } else if starts("setup-") {
        "setup"
    } else if starts("migrate-") || starts("switch-") || starts("duplicate-") {
        "migrate"
    } else {
        "other"
    }
}

/// Famille de SERVICE (CLAUDE.md § 2) : ce qui suit le verbe du nom.
fn service_of(stem: &str) -> Option<String> {
    let (_, rest) = stem.split_once('-')?;
    (!rest.is_empty()).then(|| rest.to_string())
}

/// Un playbook tel que l'API d'automatisation le décrit.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PlaybookSummary {
    /// Chemin RELATIF au dossier des playbooks — ce qu'on renvoie à
    /// `run_ansible_playbook`, stable d'une machine à l'autre.
    pub path: String,
    pub family: String,
    pub service: Option<String>,
    pub label: String,
    pub description: String,
}

/// Fichiers temporaires que le runner compose à côté des playbooks.
fn is_transient(stem: &str) -> bool {
    stem.starts_with("fleetforge_playbook_")
}

pub fn playbook_summaries(playbooks: &[AnsiblePlaybook]) -> Vec<PlaybookSummary> {
    let mut out: Vec<PlaybookSummary> = playbooks
        .iter()
        .filter(|p| !is_transient(&p.name))
        .filter_map(|p| {
            let file = Path::new(&p.path).file_name()?.to_str()?.to_string();
            Some(PlaybookSummary {
                path: file,
                family: playbook_family(&p.name).to_string(),
                service: service_of(&p.name),
                label: p.label.clone(),
                description: p.description.clone(),
            })
        })
        .collect();
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

/// Résout une référence de playbook : nom relatif (`deploy-x.yml`) ou chemin
/// absolu. Le fichier doit être un `.yml`/`.yaml` DIRECTEMENT dans le dossier
/// des playbooks, une fois les liens symboliques et les `..` résolus.
pub fn resolve_playbook(playbooks_dir: &str, reference: &str) -> Result<PathBuf> {
    let reference = reference.trim();
    if playbooks_dir.trim().is_empty() {
        return fail(FaultKind::NotConfigured, "dossier des playbooks non configuré");
    }
    if reference.is_empty() || reference.contains('\0') {
        return fail(FaultKind::InvalidArgument, "playbook manquant");
    }
    let dir = Path::new(playbooks_dir)
        .canonicalize()
        .map_err(|e| Fault::new(FaultKind::NotConfigured, format!("dossier des playbooks : {e}")))?;
    let candidate = playbook_candidate(&dir, reference);
    let unknown = || Fault::new(FaultKind::UnknownPlaybook, format!("playbook inconnu : {reference}"));
    let resolved = candidate.canonicalize().map_err(|_| unknown())?;
    let stem = resolved.file_stem().and_then(|s| s.to_str()).unwrap_or_default();
    let yaml = resolved
        .extension()
        .is_some_and(|e| e == "yml" || e == "yaml");
    if resolved.parent() != Some(dir.as_path()) || !resolved.is_file() || !yaml || is_transient(stem) {
        return Err(unknown().into());
    }
    Ok(resolved)
}

/// The path a playbook reference designates before any link is followed
/// (`reference` already trimmed): absolute as is, otherwise in `dir`.
fn playbook_candidate(dir: &Path, reference: &str) -> PathBuf {
    if Path::new(reference).is_absolute() {
        PathBuf::from(reference)
    } else {
        dir.join(reference.strip_prefix("playbooks/").unwrap_or(reference))
    }
}

/// File names of the symlinks crossed from `start` to its final target
/// (`start` included when it is a link; the target itself excluded), at
/// most 40 hops: `a2.yml` → `alias.yml` → `deploy-x.yml` gives
/// `[a2.yml, alias.yml]`. Names only — what `deny_playbooks` judges.
pub fn link_names(start: &Path) -> Vec<String> {
    let mut names = Vec::new();
    let mut current = start.to_path_buf();
    for _ in 0..40 {
        let is_link = std::fs::symlink_metadata(&current).is_ok_and(|m| m.file_type().is_symlink());
        let Some(target) = is_link.then(|| std::fs::read_link(&current).ok()).flatten() else { break };
        if let Some(name) = current.file_name().and_then(|n| n.to_str()) {
            names.push(name.to_string());
        }
        current = match current.parent() {
            Some(parent) if target.is_relative() => parent.join(target),
            _ => target,
        };
    }
    names
}

/// [`link_names`] of a playbook reference, read as [`resolve_playbook`]
/// reads it.
pub fn playbook_link_names(playbooks_dir: &str, reference: &str) -> Vec<String> {
    let Ok(dir) = Path::new(playbooks_dir).canonicalize() else { return Vec::new() };
    link_names(&playbook_candidate(&dir, reference.trim()))
}

/// Chemin relatif d'un playbook résolu, pour les empreintes et l'affichage.
pub fn playbook_name(resolved: &Path) -> String {
    resolved
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_string()
}

// === Prometheus ===

/// Longueur maximale d'une requête PromQL reçue.
pub const MAX_QUERY_LEN: usize = 4096;
/// Séries rendues au plus par une requête ; au-delà, `truncated: true`.
pub const MAX_SERIES: usize = 1000;

/// Réponse de `query_prometheus` sous sa forme « parc ».
#[derive(Debug, Clone, Serialize)]
pub struct PrometheusAnswer {
    pub parc: String,
    pub result: Vec<crate::models::PrometheusMetric>,
    pub truncated: bool,
}

/// PromQL : l'API de requête de Prometheus est en lecture seule par
/// construction ; reste à borner ce qu'on lui transmet.
pub fn validate_promql(query: &str) -> Result<()> {
    if query.trim().is_empty() || query.len() > MAX_QUERY_LEN || query.contains('\0') {
        return fail(
            FaultKind::InvalidArgument,
            format!("requête PromQL vide ou trop longue (≤ {MAX_QUERY_LEN} caractères)"),
        );
    }
    Ok(())
}

/// Instant d'évaluation : horodatage Unix (`1729850000`, `1729850000.5`) ou
/// RFC 3339 (`2026-10-25T10:00:00Z`).
pub fn validate_prom_time(time: &str) -> Result<()> {
    let valid = !time.is_empty()
        && time.len() <= 40
        && time.chars().all(|c| c.is_ascii_digit() || ".:+-TZtz".contains(c))
        && time.starts_with(|c: char| c.is_ascii_digit());
    if !valid {
        return fail(
            FaultKind::InvalidArgument,
            format!("instant invalide : {time:?} (horodatage Unix ou RFC 3339)"),
        );
    }
    Ok(())
}

/// Garde les `max` premières séries et dit s'il en a coupé.
pub fn cap_series<T>(mut series: Vec<T>, max: usize) -> (Vec<T>, bool) {
    let truncated = series.len() > max;
    series.truncate(max);
    (series, truncated)
}

// === Alertmanager ===

/// Lit une variable SIMPLE de `group_vars/<groupe>.yml` : une chaîne ou un
/// nombre en clair. Une valeur chiffrée (`!vault`) ou templatée (`{{ … }}`)
/// n'est pas résoluble ici et compte comme absente.
fn plain_group_var(playbooks_dir: &str, group: &str, key: &str) -> Option<String> {
    let path = Path::new(playbooks_dir).join("group_vars").join(format!("{group}.yml"));
    let yaml: serde_yaml::Value = serde_yaml::from_str(&std::fs::read_to_string(path).ok()?).ok()?;
    let value = match yaml.get(key)? {
        serde_yaml::Value::String(s) => s.trim().to_string(),
        serde_yaml::Value::Number(n) => n.to_string(),
        _ => return None,
    };
    (!value.is_empty() && !value.contains("{{")).then_some(value)
}

/// URL d'Alertmanager d'un parc.
///
/// Dans l'ordre :
///   1. `alertmanager_url` en clair dans `group_vars/<organisation>.yml` ;
///   2. `alertmanager_host` (entrée d'inventaire) et `alertmanager_port`
///      (défaut 9093) du même fichier — la convention des deux parcs ;
///   3. la première entrée qui porte la famille `alertmanager`, comme le fait
///      `fleet-watch` d'OpenClaw.
///
/// Pas de valeur globale de repli : comme pour Prometheus, interroger
/// l'Alertmanager d'un autre parc ne rendrait pas une liste vide mais FAUSSE.
pub fn alertmanager_url(playbooks_dir: &str, fleet: &Fleet) -> Result<String> {
    let group = &fleet.organization;
    if let Some(url) = plain_group_var(playbooks_dir, group, "alertmanager_url") {
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            return fail(FaultKind::NotConfigured, format!("alertmanager_url invalide : {url}"));
        }
        return Ok(url.trim_end_matches('/').to_string());
    }
    let port = plain_group_var(playbooks_dir, group, "alertmanager_port")
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(9093);
    let entry = plain_group_var(playbooks_dir, group, "alertmanager_host")
        .and_then(|name| fleet.host(&name).cloned())
        .or_else(|| {
            fleet
                .hosts
                .iter()
                .find(|h| h.ansible_roles.iter().any(|r| r == "alertmanager"))
                .cloned()
        });
    match entry {
        Some(h) if !h.ansible_host.trim().is_empty() => {
            Ok(format!("http://{}:{port}", h.ansible_host.trim()))
        }
        _ => fail(
            FaultKind::NotConfigured,
            format!(
                "aucun Alertmanager pour le parc {} : renseigner alertmanager_url ou \
                 alertmanager_host dans group_vars/{group}.yml",
                fleet.inventory_path
            ),
        ),
    }
}

/// Alertes actives, non silencieuses et non inhibées — ce qui part aussi par
/// e-mail et par le webhook. Le JSON de l'API v2 est rendu TEL QUEL.
pub async fn fetch_alerts(base_url: &str) -> Result<serde_json::Value> {
    let url = format!("{base_url}/api/v2/alerts");
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()?;
    let response = http
        .get(&url)
        .query(&[("active", "true"), ("silenced", "false"), ("inhibited", "false")])
        .send()
        .await
        .map_err(|e| Fault::new(FaultKind::Upstream, format!("Alertmanager injoignable ({base_url}) : {e}")))?;
    let status = response.status();
    if !status.is_success() {
        return fail(FaultKind::Upstream, format!("Alertmanager a répondu {status} ({base_url})"));
    }
    let body: serde_json::Value = response
        .json()
        .await
        .map_err(|e| Fault::new(FaultKind::Upstream, format!("réponse d'Alertmanager illisible : {e}")))?;
    if !body.is_array() {
        return fail(FaultKind::Upstream, "réponse d'Alertmanager inattendue (liste attendue)");
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fault::kind_of;
    use crate::models::AnsibleHost;

    fn host(name: &str, ip: &str, roles: &[&str]) -> AnsibleHost {
        AnsibleHost {
            name: name.into(),
            ansible_host: ip.into(),
            ansible_port: None,
            ansible_user: None,
            hostname: None,
            server_type: None,
            provider: Some("contabo".into()),
            ansible_roles: roles.iter().map(|s| s.to_string()).collect(),
            alert_exclude: vec![],
            svcprobe_port: None,
            monitor_port: None,
            groups: vec![],
            vars: Default::default(),
        }
    }

    fn fleet() -> Fleet {
        let groups = vec![AnsibleGroup {
            name: "web3c".into(),
            hosts: vec![],
            children: vec![
                AnsibleGroup {
                    name: "proxies".into(),
                    hosts: vec![host("proxy1", "10.0.0.1", &["proxy"])],
                    children: vec![],
                },
                AnsibleGroup {
                    name: "monitoring".into(),
                    hosts: vec![
                        host("monitor", "10.0.0.2", &["monitoring"]),
                        AnsibleHost {
                            vars: [("monitor".to_string(), serde_json::json!("Off"))].into(),
                            ..host("alertmanager1", "10.0.0.2", &["alertmanager"])
                        },
                    ],
                    children: vec![],
                },
            ],
        }];
        Fleet::build("web3c", "web3c", groups)
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ff-automation-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("group_vars")).unwrap();
        dir
    }

    #[test]
    fn hosts_carry_every_group_on_their_path() {
        let hosts = host_summaries(&fleet());
        let proxy = hosts.iter().find(|h| h.name == "proxy1").unwrap();
        assert_eq!(proxy.groups, vec!["web3c", "proxies"]);
        assert_eq!(proxy.roles, vec!["proxy"]);
        assert_eq!(proxy.ip, "10.0.0.1");
        assert_eq!(proxy.provider.as_deref(), Some("contabo"));
        assert!(proxy.monitored);
        let muted = hosts.iter().find(|h| h.name == "alertmanager1").unwrap();
        assert!(!muted.monitored, "monitor: \"off\", sans égard à la casse");
    }

    #[test]
    fn limits_must_name_hosts_or_groups_of_the_parc() {
        let f = fleet();
        assert!(validate_limit(&f, &["proxy1".into(), "monitoring".into(), "all".into()]).is_ok());
        for bad in ["proxy*", "!proxy1", "proxy1,monitor", "ghost", "proxies:&monitoring"] {
            let err = validate_limit(&f, &[bad.to_string()]).unwrap_err();
            assert_eq!(kind_of(&err), Some(FaultKind::UnknownHost), "{bad}");
        }
    }

    #[test]
    fn identifiers_have_a_closed_grammar() {
        assert!(validate_parc_name("web3c").is_ok());
        for bad in ["", "../etc", "/abs/web3c_inventory.yml", "-x", "a b"] {
            assert!(validate_parc_name(bad).is_err(), "{bad:?}");
        }
        assert!(validate_run_id("agenthub-1729:check").is_ok());
        // Forme des identifiants d'AgentHub : `ih-` + 32 hexadécimaux minuscules.
        let agenthub = format!("ih-{}", "0123456789abcdef".repeat(2));
        assert_eq!(agenthub.len(), 35);
        assert!(validate_run_id(&agenthub).is_ok(), "{agenthub}");
        let long = "a".repeat(129);
        for bad in ["", "a/b", "x y", "-x", long.as_str()] {
            assert!(validate_run_id(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn extra_vars_are_strict_for_automation_only() {
        let vars = |k: &str, v: &str| HashMap::from([(k.to_string(), v.to_string())]);
        assert!(validate_extra_vars(&vars("ollama_model_name", "llama3"), true).is_ok());
        assert!(validate_extra_vars(&vars("bad-name", "x"), false).is_err());
        assert!(validate_extra_vars(&vars("ansible_ssh_common_args", "-o x"), false).is_ok());
        assert!(validate_extra_vars(&vars("ansible_ssh_common_args", "-o x"), true).is_err());
        assert!(validate_extra_vars(&vars("openclaw_as_user", "env"), true).is_err());
        assert!(validate_extra_vars(&vars("ANSIBLE_BECOME", "x"), true).is_err());
        assert!(validate_extra_vars(&vars("x", "{{ lookup('pipe','id') }}"), true).is_err());
        assert!(validate_extra_vars(&vars("x", "{% if %}"), true).is_err());
        // Une ligne : ce qu'AgentHub accepte passe, rien de plus.
        for bad in ["a\nExecStartPre=/bin/id", "a\rb", "a\u{1b}[2J", "a\u{7f}"] {
            assert!(validate_extra_vars(&vars("x", bad), true).is_err(), "{bad:?}");
            assert!(validate_extra_vars(&vars("x", bad), false).is_ok(), "l'opérateur : inchangé");
        }
        for good in ["a\tb", "l'hôte du parc", "/var/log", "x; y"] {
            assert!(validate_extra_vars(&vars("x", good), true).is_ok(), "{good:?}");
        }
    }

    #[test]
    fn a_plain_value_is_inert_in_a_command_line() {
        for good in ["qwen3-8b", "9100", "a.b_c,d:e/f@g+h=i-j", "Qwen3/x.gguf", "0"] {
            assert!(is_plain_value(good), "{good:?}");
        }
        let long = "a".repeat(257);
        for bad in [
            "", "9100'; sudo -n touch /tmp/x; echo '", "a'; id", "$(id)", "`id`", "a|b", "a&b", "a;b",
            "a b", "a\nb", "a\"b", "a\\b", "a>b", "a*", "-rf", "/etc/passwd", "~root", long.as_str(),
        ] {
            assert!(!is_plain_value(bad), "{bad:?}");
        }
        assert!(is_plain_value(&"a".repeat(256)));
    }

    #[test]
    fn tags_have_a_closed_grammar_and_come_back_sorted() {
        let own = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(validate_tags(&own(&["b", "a", "b", "x.y-z_1"]), "tags").unwrap(), ["a", "b", "x.y-z_1"]);
        assert!(validate_tags(&[], "tags").unwrap().is_empty());
        let max: Vec<String> = (0..MAX_TAGS).map(|i| format!("t{i}")).collect();
        assert!(validate_tags(&max, "tags").is_ok());
        let over: Vec<String> = (0..=MAX_TAGS).map(|i| format!("t{i}")).collect();
        assert!(validate_tags(&over, "tags").is_err());
        assert!(validate_tags(&[ "a".repeat(64) ], "tags").is_ok());
        for bad in ["", "a b", "a,b", "a;id", "a/b", "$(id)", "é", "a\n", &"a".repeat(65), "{{x}}", "a=b", "--x y"] {
            let err = validate_tags(&[bad.to_string()], "tags").unwrap_err();
            assert_eq!(kind_of(&err), Some(FaultKind::InvalidArgument), "{bad:?}");
        }
    }

    #[test]
    fn playbook_globs_match_whole_names() {
        for (pattern, name, expected) in [
            ("*-fleetforge.yml", "deploy-fleetforge.yml", true),
            ("*-fleetforge.yml", "deploy-fleetforge.yml.bak", false),
            ("*-fleetforge.yml", "fleetforge.yml", false),
            ("setup-server.yml", "setup-server.yml", true),
            ("setup-server.yml", "setup-server2.yml", false),
            ("update-ufw-*.yml", "update-ufw-all.yml", true),
            ("update-s?h-*.yml", "update-ssh-x.yml", true),
            ("*", "anything.yml", true),
            ("a*b*c", "aXXbYYc", true),
            ("a*b*c", "aXXbYY", false),
            ("", "x.yml", false),
            ("*", "", true),
        ] {
            assert_eq!(glob_match(pattern, name), expected, "{pattern} ~ {name}");
        }
        for ok in ["*-fleetforge.yml", "a?b", "deploy_x.yml"] {
            assert!(validate_glob(ok).is_ok(), "{ok}");
        }
        for bad in ["", "[a]", "../x", "a b", "a/b", "{a,b}", "é*", &"a".repeat(129)] {
            assert!(validate_glob(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_limit_counts_the_hosts_it_reaches() {
        let f = fleet();
        let own = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(count_limit_hosts(&f, &own(&["proxy1"])), 1);
        assert_eq!(count_limit_hosts(&f, &own(&["proxies"])), 1);
        assert_eq!(count_limit_hosts(&f, &own(&["monitoring"])), 2);
        assert_eq!(count_limit_hosts(&f, &own(&["proxy1", "proxies", "proxy1"])), 1, "sans doublon");
        assert_eq!(count_limit_hosts(&f, &own(&["proxy1", "monitoring"])), 3);
        assert_eq!(count_limit_hosts(&f, &own(&["all"])), 3);
        assert_eq!(count_limit_hosts(&f, &own(&["web3c"])), 3, "l'organisation : tous ses hôtes");
        assert_eq!(count_limit_hosts(&f, &[]), 0);
    }

    #[test]
    fn prometheus_inputs_are_bounded() {
        assert!(validate_promql("up{job=\"exporter\"} == 0").is_ok());
        assert!(validate_promql("").is_err());
        assert!(validate_promql(&"a".repeat(MAX_QUERY_LEN + 1)).is_err());
        for ok in ["1729850000", "1729850000.5", "2026-10-25T10:00:00Z", "2026-10-25T10:00:00+02:00"] {
            assert!(validate_prom_time(ok).is_ok(), "{ok}");
        }
        for bad in ["", "now", "-1", "1729850000&query=x", "2026 10 25"] {
            assert!(validate_prom_time(bad).is_err(), "{bad:?}");
        }
        assert_eq!(cap_series(vec![1, 2, 3], 2), (vec![1, 2], true));
        assert_eq!(cap_series(vec![1, 2], 2), (vec![1, 2], false));
    }

    #[test]
    fn playbook_families_come_from_the_name() {
        for (name, family) in [
            ("deploy-fleetforge", "deploy"),
            ("remove-prometheus", "remove"),
            ("purge-monitoring", "purge"),
            ("update-security-ssh", "security"),
            ("update-ufw-all", "security"),
            ("update-prometheus-alerts", "monitoring"),
            ("deploy-exporter-sys", "monitoring"),
            ("check-monitoring", "monitoring"),
            ("deploy-backup", "backup"),
            ("restore-brk", "backup"),
            ("retarget-backups", "backup"),
            ("update-proxy", "update"),
            ("setup-server", "setup"),
            ("migrate-timescale", "migrate"),
            ("temp", "other"),
        ] {
            assert_eq!(playbook_family(name), family, "{name}");
        }
        assert_eq!(service_of("deploy-sync-server").as_deref(), Some("sync-server"));
        assert_eq!(service_of("temp"), None);
    }

    #[test]
    fn a_playbook_must_live_directly_in_the_playbooks_folder() {
        let dir = scratch("playbooks");
        std::fs::write(dir.join("deploy-x.yml"), "---\n").unwrap();
        std::fs::write(dir.join("notes.txt"), "x").unwrap();
        std::fs::write(dir.join("fleetforge_playbook_1.yml"), "---\n").unwrap();
        std::fs::create_dir_all(dir.join("roles/r/tasks")).unwrap();
        std::fs::write(dir.join("roles/r/tasks/main.yml"), "---\n").unwrap();
        let d = dir.to_str().unwrap();

        let ok = resolve_playbook(d, "deploy-x.yml").unwrap();
        assert_eq!(playbook_name(&ok), "deploy-x.yml");
        assert_eq!(resolve_playbook(d, ok.to_str().unwrap()).unwrap(), ok);
        assert_eq!(resolve_playbook(d, "playbooks/deploy-x.yml").unwrap(), ok);

        for bad in [
            "../deploy-x.yml",
            "roles/r/tasks/main.yml",
            "notes.txt",
            "missing.yml",
            "fleetforge_playbook_1.yml",
            "/etc/hosts",
            "",
        ] {
            let err = resolve_playbook(d, bad).unwrap_err();
            assert!(
                matches!(kind_of(&err), Some(FaultKind::UnknownPlaybook | FaultKind::InvalidArgument)),
                "{bad:?} : {err}"
            );
        }
    }

    #[test]
    fn the_alertmanager_url_follows_the_parc_group_vars() {
        let f = fleet();
        let dir = scratch("am");
        let d = dir.to_str().unwrap();
        let gv = dir.join("group_vars/web3c.yml");

        std::fs::write(&gv, "alertmanager_host: alertmanager1\nalertmanager_port: 9094\n").unwrap();
        assert_eq!(alertmanager_url(d, &f).unwrap(), "http://10.0.0.2:9094");

        std::fs::write(&gv, "alertmanager_url: https://am.example.org/\n").unwrap();
        assert_eq!(alertmanager_url(d, &f).unwrap(), "https://am.example.org");

        // Valeur chiffrée : non résoluble, on retombe sur la famille.
        std::fs::write(&gv, "alertmanager_url: !vault |\n  $ANSIBLE_VAULT;1.1;AES256\n  6162\n").unwrap();
        assert_eq!(alertmanager_url(d, &f).unwrap(), "http://10.0.0.2:9093");

        let mut lonely = fleet();
        lonely.hosts.retain(|h| h.name == "proxy1");
        std::fs::write(&gv, "parc_name: web3c\n").unwrap();
        let err = alertmanager_url(d, &lonely).unwrap_err();
        assert_eq!(kind_of(&err), Some(FaultKind::NotConfigured));
    }
}
