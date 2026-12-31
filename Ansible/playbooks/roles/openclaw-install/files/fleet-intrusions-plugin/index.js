// FleetForge — Copyright © 2025 Stéphane VAXELAIRE — SPDX-License-Identifier: MIT
//
// Commande `/intrusions` : elle ne passe pas par le modèle, et ne rend à OpenClaw qu'un accusé. Le détail part de
// bin/fleet-intrusions.py directement vers Telegram : la réponse d'une commande est relue ensuite par l'agent.
import { execFile } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const BIN = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "bin");

function fleetIntrusions(args) {
	const argv = [join(BIN, "fleet-intrusions.py"), join(BIN, "fleet-intrusions.json"), ...args];
	return new Promise((resolve) => {
		execFile("python3", argv, { timeout: 240000, maxBuffer: 65536 }, (error, stdout) => {
			resolve((stdout || "").trim().slice(0, 1500) || (error ? "La commande a échoué." : "Aucun résultat."));
		});
	});
}

export default {
	id: "fleet-intrusions",
	name: "Fleet intrusions",
	register(api) {
		api.registerCommand({
			name: "intrusions",
			description: "Détail des intrusions : /intrusions pour le parc, /intrusions <machine>",
			acceptsArgs: true,
			requireAuth: true,
			handler: async (ctx) => {
				if (!ctx.isAuthorizedSender) return { text: "Non autorisé." };
				const args = [ctx.channel, ctx.senderId, ctx.from, ctx.args].map((value) => String(value ?? "").slice(0, 200));
				return { text: await fleetIntrusions(args) };
			},
		});
	},
};
