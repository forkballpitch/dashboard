/*
 * GUAC GraphQL queries and the model builder for the supply-chain screen.
 * Each query runs on its own, so one unsupported/failed query (e.g. an older
 * GUAC version) does not blank the whole screen.
 */
(function (global) {
	'use strict';

	var PKG = 'fragment Pkg on Package { type namespaces { namespace names { name versions { version } } } }';
	var SRC = 'fragment Src on Source { type namespaces { namespace names { name tag commit } } }';

	var QUERIES = {
		vulns: 'query { CertifyVuln(certifyVulnSpec: {}) { id package { ...Pkg } '
			+ 'vulnerability { type vulnerabilityIDs { vulnerabilityID } } '
			+ 'metadata { scannerUri scannerVersion timeScanned dbUri } } } ' + PKG,
		vulnMeta: 'query { vulnerabilityMetadata(vulnerabilityMetadataSpec: {}) { '
			+ 'vulnerability { type vulnerabilityIDs { vulnerabilityID } } scoreType scoreValue } }',
		slsa: 'query { HasSLSA(hasSLSASpec: {}) { id subject { algorithm digest } slsa { '
			+ 'builtFrom { algorithm digest } builtBy { uri } buildType slsaPredicate { key value } '
			+ 'slsaVersion startedOn finishedOn origin } } }',
		scorecards: 'query { scorecards(scorecardSpec: {}) { source { ...Src } scorecard { '
			+ 'timeScanned aggregateScore checks { check score } scorecardVersion } } } ' + SRC,
		sboms: 'query { HasSBOM(hasSBOMSpec: {}) { id subject { __typename ... on Package { ...Pkg } '
			+ '... on Artifact { algorithm digest } } uri algorithm digest downloadLocation knownSince origin } } ' + PKG,
		bad: 'query { CertifyBad(certifyBadSpec: {}) { id justification knownSince origin subject { __typename '
			+ '... on Package { ...Pkg } ... on Source { ...Src } ... on Artifact { algorithm digest } } } } ' + PKG + ' ' + SRC,
		occurrences: 'query { IsOccurrence(isOccurrenceSpec: {}) { subject { __typename ... on Package { ...Pkg } '
			+ '... on Source { ...Src } } artifact { algorithm digest } } } ' + PKG + ' ' + SRC,
		sourceAt: 'query { HasSourceAt(hasSourceAtSpec: {}) { package { ...Pkg } source { ...Src } } } ' + PKG + ' ' + SRC,
		deps: 'query { IsDependency(isDependencySpec: {}) { package { ...Pkg } dependencyPackage { ...Pkg } '
			+ 'versionRange dependencyType } } ' + PKG
	};

	/* ---------- flatteners for GUAC's package / source tries ---------- */

	function flattenPkg(p) {
		var out = [];
		(p && p.namespaces || []).forEach(function (ns) {
			(ns.names || []).forEach(function (n) {
				var base = 'pkg:' + p.type + '/' + (ns.namespace ? encodeNs(ns.namespace) + '/' : '') + n.name;
				var versions = n.versions && n.versions.length ? n.versions : [{ version: '' }];
				versions.forEach(function (v) {
					out.push({
						type: p.type, namespace: ns.namespace, name: n.name, version: v.version || '',
						nameKey: base, purl: v.version ? base + '@' + v.version : base
					});
				});
			});
		});
		return out;
	}

	function encodeNs(ns) {
		return ns.charAt(0) === '@' ? '%40' + ns.substring(1) : ns;
	}

	function firstPkg(p) {
		return flattenPkg(p)[0] || { purl: '(unknown)', nameKey: '(unknown)', name: '?', version: '' };
	}

	function flattenSrc(s) {
		var ns = s && s.namespaces && s.namespaces[0];
		var n = ns && ns.names && ns.names[0];
		if (!n) return '(unknown)';
		return ns.namespace + '/' + n.name;
	}

	function digestKey(a) {
		return a ? (a.algorithm + ':' + a.digest) : '';
	}

	/* ---------- severity ---------- */

	var SEVERITIES = ['critical', 'high', 'medium', 'low', 'unknown'];

	function severityOf(score) {
		if (score === null || score === undefined) return 'unknown';
		if (score >= 9) return 'critical';
		if (score >= 7) return 'high';
		if (score >= 4) return 'medium';
		return 'low';
	}

	function emptyCounts() {
		return { critical: 0, high: 0, medium: 0, low: 0, unknown: 0, total: 0 };
	}

	/* ---------- model ---------- */

	function buildModel(raw, policy) {
		var data = function (key, field) { return raw[key] && raw[key][field] || []; };

		// CVSS score per vulnerability id (highest one wins)
		var scoreById = {};
		data('vulnMeta', 'vulnerabilityMetadata').forEach(function (m) {
			(m.vulnerability.vulnerabilityIDs || []).forEach(function (v) {
				var id = v.vulnerabilityID.toUpperCase();
				if (scoreById[id] === undefined || m.scoreValue > scoreById[id]) scoreById[id] = m.scoreValue;
			});
		});

		var vulns = [];
		data('vulns', 'CertifyVuln').forEach(function (c) {
			if (!c.vulnerability || c.vulnerability.type === 'novuln') return;
			var pkg = firstPkg(c.package);
			(c.vulnerability.vulnerabilityIDs || []).forEach(function (v) {
				var id = v.vulnerabilityID.toUpperCase();
				var score = scoreById[id];
				vulns.push({
					id: id, pkg: pkg, score: score === undefined ? null : score,
					severity: severityOf(score), scanner: c.metadata && c.metadata.scannerUri,
					timeScanned: c.metadata && c.metadata.timeScanned
				});
			});
		});

		var bad = data('bad', 'CertifyBad').map(function (b) {
			var s = b.subject || {}, label, key, kind = s.__typename;
			if (kind === 'Package') { var p = firstPkg(s); label = p.purl; key = p.purl; }
			else if (kind === 'Source') { label = flattenSrc(s); key = 'src:' + label; }
			else { label = digestKey(s); key = label; }
			return { kind: kind, label: label, key: key, justification: b.justification, knownSince: b.knownSince, origin: b.origin };
		});

		// dependency graph keyed by package name (version-agnostic, matches GUAC's name-level edges)
		var depEdges = {};
		var pkgIndex = {};
		data('deps', 'IsDependency').forEach(function (d) {
			var from = firstPkg(d.package), to = firstPkg(d.dependencyPackage);
			pkgIndex[from.purl] = from; pkgIndex[to.purl] = to;
			(depEdges[from.nameKey] = depEdges[from.nameKey] || []).push({ pkg: to, type: d.dependencyType, range: d.versionRange });
		});
		vulns.forEach(function (v) { pkgIndex[v.pkg.purl] = v.pkg; });

		var slsa = data('slsa', 'HasSLSA').map(function (h) {
			var s = h.slsa || {};
			return {
				subject: digestKey(h.subject), builder: s.builtBy && s.builtBy.uri, buildType: s.buildType,
				version: s.slsaVersion, startedOn: s.startedOn, finishedOn: s.finishedOn, origin: s.origin,
				builtFrom: (s.builtFrom || []).map(digestKey), predicate: s.slsaPredicate || [],
				trusted: isTrustedBuilder(s.builtBy && s.builtBy.uri, policy)
			};
		});
		var slsaByDigest = {};
		slsa.forEach(function (s) { slsaByDigest[s.subject] = s; });

		var scorecards = data('scorecards', 'scorecards').map(function (s) {
			var checks = {};
			(s.scorecard.checks || []).forEach(function (c) { checks[c.check] = c.score; });
			return {
				repo: flattenSrc(s.source), score: s.scorecard.aggregateScore, checks: checks,
				timeScanned: s.scorecard.timeScanned, version: s.scorecard.scorecardVersion
			};
		});
		var scoreByRepo = {};
		scorecards.forEach(function (s) { scoreByRepo[s.repo] = s; });

		var artifactsByPurl = {};
		var purlByDigest = {};
		data('occurrences', 'IsOccurrence').forEach(function (o) {
			if (!o.subject || o.subject.__typename !== 'Package') return;
			var p = firstPkg(o.subject), d = digestKey(o.artifact);
			(artifactsByPurl[p.purl] = artifactsByPurl[p.purl] || []).push(d);
			purlByDigest[d] = p;
		});

		var sourceByPurl = {};
		data('sourceAt', 'HasSourceAt').forEach(function (h) {
			flattenPkg(h.package).forEach(function (p) {
				sourceByPurl[p.purl] = flattenSrc(h.source);
				sourceByPurl[p.nameKey] = sourceByPurl[p.nameKey] || flattenSrc(h.source);
			});
		});

		// Applications = anything with an SBOM in GUAC
		var appsByPurl = {};
		data('sboms', 'HasSBOM').forEach(function (s) {
			var subj = s.subject || {}, pkg;
			if (subj.__typename === 'Package') pkg = firstPkg(subj);
			else pkg = purlByDigest[digestKey(subj)];
			if (!pkg || appsByPurl[pkg.purl]) return;
			appsByPurl[pkg.purl] = { pkg: pkg, sbom: { uri: s.uri, digest: s.digest, knownSince: s.knownSince, origin: s.origin } };
		});

		var badByKey = {};
		bad.forEach(function (b) { badByKey[b.key] = b; });

		var apps = Object.keys(appsByPurl).map(function (purl) {
			var app = appsByPurl[purl];
			var closure = dependencyClosure(app.pkg, depEdges);
			var memberKeys = {};
			closure.forEach(function (c) { memberKeys[c.pkg.nameKey] = c; });
			memberKeys[app.pkg.nameKey] = { pkg: app.pkg, path: [] };

			app.dependencies = closure;
			app.vulns = vulns.filter(function (v) {
				var m = memberKeys[v.pkg.nameKey];
				return m && (!m.pkg.version || !v.pkg.version || m.pkg.version === v.pkg.version);
			}).map(function (v) {
				return angularCopy(v, { path: memberKeys[v.pkg.nameKey].path });
			});
			app.counts = countSeverities(app.vulns);
			app.bad = [];
			Object.keys(memberKeys).forEach(function (k) {
				var m = memberKeys[k], b = badByKey[m.pkg.purl] || badByKey[m.pkg.nameKey];
				if (b) app.bad.push(angularCopy(b, { path: m.path }));
			});
			app.artifacts = artifactsByPurl[purl] || [];
			app.provenance = app.artifacts.map(function (d) { return slsaByDigest[d]; }).filter(Boolean)[0] || null;
			app.source = sourceByPurl[purl] || sourceByPurl[app.pkg.nameKey] || null;
			app.scorecard = app.source ? scoreByRepo[app.source] || null : null;
			if (app.source && badByKey['src:' + app.source]) app.bad.push(badByKey['src:' + app.source]);
			app.gate = evaluateGate(app, policy);
			return app;
		});
		apps.sort(function (a, b) { return gateRank(b.gate.status) - gateRank(a.gate.status) || b.counts.total - a.counts.total; });

		return {
			apps: apps, vulns: vulns, bad: bad, slsa: slsa, scorecards: scorecards,
			packageCount: Object.keys(pkgIndex).length, counts: countSeverities(uniqueFindings(vulns)),
			depEdges: depEdges, pkgIndex: pkgIndex
		};
	}

	function angularCopy(src, extra) {
		var o = {};
		Object.keys(src).forEach(function (k) { o[k] = src[k]; });
		Object.keys(extra).forEach(function (k) { o[k] = extra[k]; });
		return o;
	}

	function uniqueFindings(vulns) {
		var seen = {};
		return vulns.filter(function (v) {
			var k = v.id + '|' + v.pkg.purl;
			if (seen[k]) return false;
			seen[k] = true;
			return true;
		});
	}

	function countSeverities(vulns) {
		var c = emptyCounts();
		vulns.forEach(function (v) { c[v.severity]++; c.total++; });
		return c;
	}

	/* breadth-first walk so each dependency keeps its shortest path from the app */
	function dependencyClosure(root, edges) {
		var seen = {}, out = [], queue = [{ pkg: root, path: [] }];
		seen[root.nameKey] = true;
		while (queue.length) {
			var cur = queue.shift();
			(edges[cur.pkg.nameKey] || []).forEach(function (e) {
				if (seen[e.pkg.nameKey]) return;
				seen[e.pkg.nameKey] = true;
				var item = { pkg: e.pkg, type: e.type, path: cur.path.concat([cur.pkg.name]), depth: cur.path.length + 1 };
				out.push(item);
				queue.push(item);
			});
		}
		return out;
	}

	/* ---------- policy gate ---------- */

	function isTrustedBuilder(uri, policy) {
		if (!uri) return false;
		return (policy.trustedBuilders || []).some(function (prefix) {
			return prefix && uri.indexOf(prefix.trim()) === 0;
		});
	}

	function evaluateGate(app, policy) {
		var checks = [];
		function add(name, status, detail) { checks.push({ name: name, status: status, detail: detail }); }

		add('Critical 취약점', app.counts.critical > policy.maxCritical ? 'fail' : 'pass',
			app.counts.critical + '건 (허용 ' + policy.maxCritical + ')');
		add('High 취약점', app.counts.high > policy.maxHigh ? 'warn' : 'pass',
			app.counts.high + '건 (허용 ' + policy.maxHigh + ')');
		add('악성/금지 컴포넌트 (CertifyBad)', app.bad.length ? 'fail' : 'pass',
			app.bad.length ? app.bad.map(function (b) { return b.label; }).join(', ') : '없음');
		if (!app.provenance) {
			add('SLSA 빌드 출처증명', policy.requireProvenance ? 'fail' : 'warn', '빌드 아티팩트에 provenance 없음');
		} else {
			add('SLSA 빌드 출처증명', 'pass', 'SLSA ' + (app.provenance.version || '') + ' 확인');
			add('신뢰된 빌더', app.provenance.trusted ? 'pass' : 'warn', app.provenance.builder || '(unknown)');
		}
		if (!app.scorecard) {
			add('소스 저장소 Scorecard', 'warn', app.source ? '스코어카드 없음: ' + app.source : '소스 저장소 매핑 없음');
		} else {
			add('소스 저장소 Scorecard', app.scorecard.score < policy.minScorecard ? 'warn' : 'pass',
				app.scorecard.score.toFixed(1) + ' / 10 (기준 ' + policy.minScorecard + ')');
			var dw = app.scorecard.checks['Dangerous-Workflow'];
			if (dw !== undefined && dw >= 0) {
				add('위험한 CI 워크플로', dw < 10 ? 'fail' : 'pass', 'Dangerous-Workflow ' + dw + ' / 10');
			}
		}

		var status = checks.some(function (c) { return c.status === 'fail'; }) ? 'fail'
			: checks.some(function (c) { return c.status === 'warn'; }) ? 'warn' : 'pass';
		return { status: status, checks: checks };
	}

	function gateRank(s) { return s === 'fail' ? 2 : s === 'warn' ? 1 : 0; }

	global.GuacModel = {
		QUERIES: QUERIES, SEVERITIES: SEVERITIES, buildModel: buildModel,
		dependencyClosure: dependencyClosure, flattenPkg: flattenPkg
	};
})(window);
