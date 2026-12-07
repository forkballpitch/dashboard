#!/usr/bin/env node
/*
 * CI release gate backed by GUAC. Uses the exact same queries and rules as the
 * /supply-chain dashboard (src/main/resources/static/js/app/guac/guac-queries.js).
 *
 *   GUAC_GRAPHQL_URL=http://guac:8080/query node scripts/supply-chain-gate.js pkg:maven/com.example/bootdemo
 *
 * Exits 1 when the gate fails (or when --strict and it warns), 2 on errors.
 * Policy overrides: MAX_CRITICAL, MAX_HIGH, MIN_SCORECARD, REQUIRE_PROVENANCE, TRUSTED_BUILDERS (comma separated).
 */
'use strict';
const path = require('path');

global.window = global;
require(path.join(__dirname, '../src/main/resources/static/js/app/guac/guac-queries.js'));

const env = process.env;
const args = process.argv.slice(2);
const strict = args.includes('--strict');
const target = args.find(a => !a.startsWith('--'));
const endpoint = env.GUAC_GRAPHQL_URL || 'http://localhost:8080/query';
const policy = {
	maxCritical: Number(env.MAX_CRITICAL || 0),
	maxHigh: Number(env.MAX_HIGH || 5),
	minScorecard: Number(env.MIN_SCORECARD || 6),
	requireProvenance: (env.REQUIRE_PROVENANCE || 'true') !== 'false',
	trustedBuilders: (env.TRUSTED_BUILDERS || 'https://github.com/slsa-framework/slsa-github-generator/').split(',')
};

async function run(query) {
	const res = await fetch(endpoint, {
		method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ query })
	});
	const body = await res.json();
	if (body.errors && body.errors.length) throw new Error(body.errors[0].message);
	return body.data;
}

(async () => {
	const raw = {};
	for (const [key, query] of Object.entries(GuacModel.QUERIES)) {
		try { raw[key] = await run(query); } catch (e) { console.error(`warn: ${key} query failed: ${e.message}`); }
	}
	if (!raw.sboms) throw new Error('could not read SBOMs from GUAC at ' + endpoint);

	const model = GuacModel.buildModel(raw, policy);
	const apps = target ? model.apps.filter(a => a.pkg.purl === target || a.pkg.nameKey === target) : model.apps;
	if (!apps.length) throw new Error(target ? `no SBOM for ${target} in GUAC` : 'no SBOMs in GUAC');

	const icon = { pass: 'PASS', warn: 'WARN', fail: 'FAIL' };
	let worst = 'pass';
	for (const app of apps) {
		console.log(`\n[${icon[app.gate.status]}] ${app.pkg.purl}`);
		for (const c of app.gate.checks) console.log(`   ${icon[c.status]}  ${c.name}: ${c.detail}`);
		for (const v of app.vulns.filter(v => v.severity === 'critical')) {
			console.log(`         ${v.id} (${v.score}) in ${v.pkg.purl}`);
		}
		if (app.gate.status === 'fail' || (app.gate.status === 'warn' && worst === 'pass')) worst = app.gate.status;
	}
	console.log(`\nsupply-chain gate: ${icon[worst]}`);
	process.exit(worst === 'fail' || (strict && worst === 'warn') ? 1 : 0);
})().catch(e => { console.error('error: ' + e.message); process.exit(2); });
