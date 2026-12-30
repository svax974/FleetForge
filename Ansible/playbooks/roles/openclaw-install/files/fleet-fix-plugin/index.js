// FleetForge — Copyright © 2025 Stéphane VAXELAIRE — SPDX-License-Identifier: MIT
//
// Commande `/fix` : elle répond sans passer par le modèle. Canal, expéditeur et conversation viennent de la passerelle
// OpenClaw ; toute la logique (autorisation, catalogue, exécution unique) est dans bin/fleet-fix.py.
import { execFile } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const BIN = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "bin");

function fleetFix(args) {
	const argv = [join(BIN, "fleet-fix.py"), join(BIN, "fleet-fix.json"), ...args];
	return new Promise((resolve) => {
		execFile("python3", argv, { timeout: 240000, maxBuffer: 65536 }, (error, stdout) => {
			resolve((stdout || "").trim().slice(0, 3500) || (error ? "La commande a échoué." : "Aucun résultat."));
		});
	});
}

export default {
	id: "fleet-fix",
	name: "Fleet fix",
	register(api) {
		api.registerCommand({
			name: "fix",
			description: "Correctifs proposés : /fix pour la liste, /fix <code> pour appliquer",
			acceptsArgs: true,
			requireAuth: true,
			handler: async (ctx) => {
				if (!ctx.isAuthorizedSender) return { text: "Non autorisé." };
				const args = [ctx.channel, ctx.senderId, ctx.from, ctx.args].map((value) => String(value ?? "").slice(0, 200));
				return { text: await fleetFix(args) };
			},
		});
	},
};
