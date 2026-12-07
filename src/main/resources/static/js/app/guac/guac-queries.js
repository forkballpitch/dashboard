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

	function buildModel(raw, policy, runtime) {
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
		var rt = attachRuntime(apps, runtime);

		apps.sort(function (a, b) { return gateRank(b.gate.status) - gateRank(a.gate.status) || b.counts.total - a.counts.total; });

		return {
			apps: apps, vulns: vulns, bad: bad, slsa: slsa, scorecards: scorecards,
			packageCount: Object.keys(pkgIndex).length, counts: countSeverities(uniqueFindings(vulns)),
			depEdges: depEdges, pkgIndex: pkgIndex, runtime: rt
		};
	}

	/* ---------- runtime (Kubernetes) ---------- */

	/* match each running container to a GUAC artifact by image digest */
	function attachRuntime(apps, runtime) {
		var rt = { configured: !!(runtime && runtime.configured), clusters: [], workloads: [], unknown: [], blockedRunning: [] };
		var appByDigest = {};
		apps.forEach(function (a) {
			a.deployments = [];
			a.artifacts.forEach(function (d) { appByDigest[d.replace(/^sha256:/, '')] = a; });
		});
		(runtime && runtime.clusters || []).forEach(function (c) {
			rt.clusters.push({ name: c.name, ok: c.ok, error: c.error, count: (c.workloads || []).length });
			(c.workloads || []).forEach(function (w) {
				var digest = w.digest ? w.digest.replace(/^sha256:/, '') : null;
				var app = digest ? appByDigest[digest] || null : null;
				var row = angularCopy(w, { cluster: c.name, app: app, id: c.name + '/' + w.namespace + '/' + w.name + '/' + w.container });
				rt.workloads.push(row);
				if (app) app.deployments.push(row);
				else rt.unknown.push(row);
			});
		});
		apps.forEach(function (a) {
			if (a.gate.status === 'fail' && a.deployments.length) rt.blockedRunning.push(a);
		});
		return rt;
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


	/* ---------- supply-chain graph (source → build → artifact → app → deps → vulns) ---------- */

	var L_DEPLOY = 3, L_APP = 4;
	var NODE_W = 210, VULN_W = 170, NODE_H = 46, COL_GAP = 72, ROW_GAP = 14, PAD = 16;
	var SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3, unknown: 4 };

	function buildGraph(model, apps, opts) {
		opts = opts || {};
		var nodes = {}, edges = [], edgeSeen = {};

		function node(id, n) {
			if (!nodes[id]) { n.id = id; nodes[id] = n; }
			return nodes[id];
		}
		function edge(from, to, kind, dashed) {
			var k = from + '>' + to;
			if (edgeSeen[k] || from === to) return;
			edgeSeen[k] = true;
			edges.push({ from: from, to: to, kind: kind, dashed: !!dashed });
		}

		apps.forEach(function (app) {
			var appId = 'pkg:' + app.pkg.nameKey;
			var sc = app.scorecard;
			var srcId = app.source ? 'src:' + app.source : 'src:none:' + app.pkg.purl;
			node(srcId, app.source ? {
				type: 'source', label: app.source, missing: false, layer: 0,
				sub: sc ? 'Scorecard ' + sc.score.toFixed(1) : 'Scorecard 없음',
				status: !sc ? 'warn' : (sc.checks['Dangerous-Workflow'] === 0 || sc.score < opts.minScorecard ? 'warn' : 'pass')
			} : { type: 'source', label: '소스 매핑 없음', sub: 'HasSourceAt 없음', missing: true, layer: 0, status: 'warn' });

			var p = app.provenance;
			var builderId = p ? 'builder:' + p.builder : 'builder:none:' + app.pkg.purl;
			node(builderId, p ? {
				type: 'builder', label: shortBuilder(p.builder), full: p.builder, sub: 'SLSA ' + (p.version || ''),
				status: p.trusted ? 'pass' : 'warn', layer: 1
			} : { type: 'builder', label: '출처증명 없음', sub: 'HasSLSA 없음', missing: true, layer: 1,
				status: opts.requireProvenance ? 'fail' : 'warn' });

			var digest = app.artifacts[0];
			var artId = digest ? 'art:' + digest : 'art:none:' + app.pkg.purl;
			node(artId, digest ? { type: 'artifact', label: digest.replace(/^(\w+:)(.{12}).*$/, '$1$2…'), full: digest, sub: '빌드 아티팩트', status: 'none', layer: 2 }
				: { type: 'artifact', label: '아티팩트 없음', sub: 'IsOccurrence 없음', missing: true, status: 'warn', layer: 2 });

			node(appId, { type: 'app', label: app.pkg.name + '@' + app.pkg.version, full: app.pkg.purl, sub: 'SBOM · ' + (app.sbom.origin || 'HasSBOM'),
				status: app.gate.status, layer: L_APP, pkg: app.pkg, app: app });

			(app.deployments || []).forEach(function (w) {
				var did = 'deploy:' + w.id;
				node(did, { type: 'deploy', label: w.cluster + '/' + w.namespace, full: w.cluster + ' · ' + w.namespace + ' · ' + w.kind + '/' + w.name + ' (' + w.container + ')',
					sub: w.kind + '/' + w.name + ' · ' + w.ready + '/' + w.replicas + ' Ready', status: app.gate.status === 'pass' ? 'none' : app.gate.status,
					layer: L_DEPLOY, workload: w, appId: appId });
				edge(artId, did, 'running');
			});

			edge(srcId, builderId, 'builtFrom', !p || !app.source);
			edge(builderId, artId, 'builtBy', !p || !digest);
			edge(artId, appId, 'IsOccurrence', !digest);

			// dependency edges straight from GUAC's IsDependency graph
			var seen = {}, queue = [app.pkg];
			seen[app.pkg.nameKey] = true;
			while (queue.length) {
				var cur = queue.shift();
				(model.depEdges[cur.nameKey] || []).forEach(function (e) {
					var id = 'pkg:' + e.pkg.nameKey;
					node(id, { type: 'package', label: pkgLabel(e.pkg), full: e.pkg.purl, pkg: e.pkg, layer: L_APP + 1 });
					edge('pkg:' + cur.nameKey, id, 'IsDependency');
					if (!seen[e.pkg.nameKey]) { seen[e.pkg.nameKey] = true; queue.push(e.pkg); }
				});
			}

			app.vulns.forEach(function (v) {
				var pid = 'pkg:' + v.pkg.nameKey;
				if (!nodes[pid]) node(pid, { type: 'package', label: pkgLabel(v.pkg), full: v.pkg.purl, pkg: v.pkg, layer: L_APP + 1 });
				var pn = nodes[pid];
				pn.vulns = pn.vulns || {};
				pn.vulns[v.id] = v;
				var vid = 'vuln:' + v.id;
				node(vid, { type: 'vuln', label: v.id, sub: v.score === null ? 'CVSS –' : 'CVSS ' + v.score.toFixed(1), severity: v.severity, status: 'none', vuln: v });
				edge(pid, vid, 'CertifyVuln');
			});
			app.bad.forEach(function (b) {
				Object.keys(nodes).forEach(function (id) {
					var n = nodes[id];
					if (n.pkg && (n.pkg.purl === b.key || n.pkg.nameKey === b.key)) { n.bad = b; }
				});
			});
		});

		// package status: bad / critical → fail, high / medium → warn
		Object.keys(nodes).forEach(function (id) {
			var n = nodes[id];
			if (n.type !== 'package' && n.type !== 'app') return;
			var vs = Object.keys(n.vulns || {}).map(function (k) { return n.vulns[k]; });
			n.vulnList = vs.sort(function (a, b) { return SEV_RANK[a.severity] - SEV_RANK[b.severity]; });
			n.counts = { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 };
			vs.forEach(function (v) { n.counts[v.severity]++; });
			if (n.type === 'package') {
				n.status = n.bad || n.counts.critical ? 'fail' : (n.counts.high || n.counts.medium) ? 'warn' : 'none';
				n.sub = n.bad ? '악성 컴포넌트 (CertifyBad)' : vs.length ? summarize(n.counts) : '알려진 취약점 없음';
			}
		});

		if (opts.riskOnly) pruneClean(nodes, edges);
		if (opts.hideVulns) {
			Object.keys(nodes).forEach(function (id) { if (nodes[id].type === 'vuln') delete nodes[id]; });
			edges = edges.filter(function (e) { return nodes[e.from] && nodes[e.to]; });
		}
		return layout(nodes, edges);
	}

	/* Go major-version modules are stored as name "v4" under ".../jwt": show "jwt/v4" */
	function pkgLabel(p) {
		var name = p.name;
		if (/^v\d+$/.test(name) && p.namespace) name = p.namespace.split('/').pop() + '/' + name;
		return name + (p.version ? '@' + p.version : '');
	}

	function summarize(c) {
		return ['critical', 'high', 'medium', 'low'].filter(function (s) { return c[s]; })
			.map(function (s) { return s.charAt(0).toUpperCase() + ' ' + c[s]; }).join(' · ');
	}

	function shortBuilder(uri) {
		if (!uri) return '(unknown)';
		var m = uri.replace(/@.*$/, '').match(/\/([^\/]+?)(\.ya?ml)?$/);
		var host = (uri.match(/^\w+:\/\/([^\/]+)/) || [])[1] || '';
		return (host ? host.replace(/^www\./, '') + ' · ' : '') + (m ? m[1] : uri);
	}

	/* keep only packages that are risky or lead to something risky */
	function pruneClean(nodes, edges) {
		var out = {};
		edges.forEach(function (e) { (out[e.from] = out[e.from] || []).push(e.to); });
		var memo = {};
		function risky(id, stack) {
			if (memo[id] !== undefined) return memo[id];
			if (stack[id]) return false;
			stack[id] = true;
			var n = nodes[id];
			var r = n.type === 'vuln' || !!n.bad || (n.vulnList && n.vulnList.length > 0);
			(out[id] || []).forEach(function (t) { if (risky(t, stack)) r = true; });
			delete stack[id];
			return (memo[id] = r);
		}
		Object.keys(nodes).forEach(function (id) {
			if (nodes[id].type === 'package' && !risky(id, {})) delete nodes[id];
		});
		for (var i = edges.length - 1; i >= 0; i--) {
			if (!nodes[edges[i].from] || !nodes[edges[i].to]) edges.splice(i, 1);
		}
	}

	function layout(nodes, edges) {
		var ids = Object.keys(nodes);
		// longest-path layering for packages so every dependency edge points right
		for (var iter = 0; iter < ids.length; iter++) {
			var changed = false;
			edges.forEach(function (e) {
				var a = nodes[e.from], b = nodes[e.to];
				if (b.type === 'package' && b.layer < a.layer + 1 && a.layer + 1 < L_APP + 1 + ids.length) { b.layer = a.layer + 1; changed = true; }
			});
			if (!changed) break;
		}
		var maxPkg = L_APP;
		ids.forEach(function (id) { if (nodes[id].type === 'package' || nodes[id].type === 'app') maxPkg = Math.max(maxPkg, nodes[id].layer); });
		ids.forEach(function (id) { if (nodes[id].type === 'vuln') nodes[id].layer = maxPkg + 1; });

		var cols = [];
		ids.forEach(function (id) { var n = nodes[id]; (cols[n.layer] = cols[n.layer] || []).push(n); });
		var parents = {};
		edges.forEach(function (e) { (parents[e.to] = parents[e.to] || []).push(e.from); });

		// order each column by the average row of its parents (barycenter) to cut crossings
		cols.forEach(function (col, li) {
			if (!col) return;
			col.forEach(function (n, i) {
				var ps = (parents[n.id] || []).map(function (p) { return nodes[p]; }).filter(function (p) { return p.layer < li && p.row !== undefined; });
				n.bary = ps.length ? ps.reduce(function (s, p) { return s + p.row; }, 0) / ps.length : i;
				if (n.type === 'vuln') n.bary += SEV_RANK[n.severity] * 0.001;
			});
			col.sort(function (a, b) { return a.bary - b.bary || (a.label < b.label ? -1 : 1); });
			col.forEach(function (n, i) { n.row = i; });
		});

		var maxRows = Math.max.apply(null, cols.map(function (c) { return c ? c.length : 0; }));
		var height = PAD * 2 + maxRows * NODE_H + (maxRows - 1) * ROW_GAP;
		var x = PAD, colX = [];
		cols.forEach(function (col, li) {
			colX[li] = x;
			x += (col && col[0] && col[0].type === 'vuln' ? VULN_W : NODE_W) + COL_GAP;
		});
		cols.forEach(function (col, li) {
			if (!col) return;
			var colH = col.length * NODE_H + (col.length - 1) * ROW_GAP;
			var top = (height - colH) / 2;
			col.forEach(function (n, i) {
				n.w = n.type === 'vuln' ? VULN_W : NODE_W;
				n.h = NODE_H;
				n.x = colX[li];
				n.y = top + i * (NODE_H + ROW_GAP);
			});
		});

		edges.forEach(function (e) {
			var a = nodes[e.from], b = nodes[e.to];
			var x1 = a.x + a.w, y1 = a.y + a.h / 2, x2 = b.x, y2 = b.y + b.h / 2;
			if (x2 <= x1) { // cycle / same column: loop around underneath
				var low = Math.max(a.y, b.y) + NODE_H + 10;
				e.d = 'M' + x1 + ',' + y1 + ' C' + (x1 + 40) + ',' + low + ' ' + (x2 - 40) + ',' + low + ' ' + x2 + ',' + y2;
			} else {
				var mx = (x1 + x2) / 2;
				e.d = 'M' + x1 + ',' + y1 + ' C' + mx + ',' + y1 + ' ' + mx + ',' + y2 + ' ' + x2 + ',' + y2;
			}
			e.long = b.layer - a.layer > 1;
			e.lx = (x1 + x2) / 2;
			e.ly = (y1 + y2) / 2 - 6;
		});

		var list = ids.map(function (id) { return nodes[id]; });
		return {
			nodes: list, edges: edges, byId: nodes,
			width: x - COL_GAP + PAD, height: height,
			columns: cols.map(function (c, i) { return { x: colX[i], type: c && c[0] ? c[0].type : null }; })
		};
	}

	/* every node upstream and downstream of id */
	function connected(graph, id) {
		var set = {}, up = {}, down = {};
		graph.edges.forEach(function (e) {
			(down[e.from] = down[e.from] || []).push(e.to);
			(up[e.to] = up[e.to] || []).push(e.from);
		});
		function walk(start, adj) {
			var stack = [start];
			while (stack.length) {
				var cur = stack.pop();
				(adj[cur] || []).forEach(function (n) { if (!set[n]) { set[n] = true; stack.push(n); } });
			}
		}
		set[id] = true;
		walk(id, up);
		walk(id, down);
		// a deployment runs its app: include the app and everything it pulls in
		var n = graph.byId[id];
		if (n && n.appId && graph.byId[n.appId]) { set[n.appId] = true; walk(n.appId, down); }
		return set;
	}

	global.GuacModel = {
		QUERIES: QUERIES, SEVERITIES: SEVERITIES, buildModel: buildModel,
		dependencyClosure: dependencyClosure, flattenPkg: flattenPkg,
		buildGraph: buildGraph, connectedNodes: connected
	};
})(window);
