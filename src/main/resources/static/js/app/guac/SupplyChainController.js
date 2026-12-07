(function () {
	'use strict';

	var DEFAULT_POLICY = {
		maxCritical: 0,
		maxHigh: 5,
		minScorecard: 6,
		requireProvenance: true,
		trustedBuilders: [
			'https://github.com/slsa-framework/slsa-github-generator/',
			'https://github.com/actions/runner/github-hosted',
			'https://cloudbuild.googleapis.com/'
		]
	};
	var POLICY_KEY = 'supplyChain.policy';

	var SCORECARD_CHECKS = ['Dangerous-Workflow', 'Token-Permissions', 'Pinned-Dependencies', 'Branch-Protection',
		'Code-Review', 'Signed-Releases', 'SAST', 'CI-Tests', 'Vulnerabilities', 'Dependency-Update-Tool'];

	angular.module('supplyChain', [])
		.controller('SupplyChainController', ['$scope', '$http', '$q', '$timeout', function ($scope, $http, $q, $timeout) {
			var raw = {};
			var runtime = null;

			$scope.tab = 'gate';
			// a setter, because a plain `tab = ...` inside ng-if would only touch the child scope
			$scope.setTab = function (tab) { $scope.tab = tab; };
			$scope.severities = GuacModel.SEVERITIES;
			$scope.scorecardChecks = SCORECARD_CHECKS;
			$scope.policy = loadPolicy();
			$scope.policyText = { trustedBuilders: $scope.policy.trustedBuilders.join('\n') };
			$scope.vulnFilter = { text: '', severity: '' };
			$scope.impact = { query: '' };
			$scope.state = { loading: false, mode: 'live', errors: [], endpoint: '', loadedAt: null };

			$http.get('/api/guac/config').then(function (r) { $scope.state.endpoint = r.data.endpoint; });

			$scope.refresh = function () {
				$scope.state.loading = true;
				$scope.state.errors = [];
				var keys = Object.keys(GuacModel.QUERIES);
				var calls = keys.map(function (key) {
					return $http.post('/api/guac/query', { query: GuacModel.QUERIES[key] }).then(function (r) {
						if (r.data.errors && r.data.errors.length) throw { data: r.data };
						return r.data.data;
					}).catch(function (e) {
						var msg = e && e.data && e.data.errors ? e.data.errors[0].message : ('HTTP ' + (e && e.status));
						$scope.state.errors.push({ query: key, message: msg });
						return null;
					});
				});
				var runtimeCall = $http.get('/api/clusters/workloads').then(function (r) { return r.data; })
					.catch(function (e) { return { configured: true, clusters: [{ name: '(api)', ok: false, error: 'HTTP ' + e.status }] }; });
				$q.all(calls.concat([runtimeCall])).then(function (results) {
					var liveRuntime = results.pop();
					var live = {};
					keys.forEach(function (k, i) { live[k] = results[i]; });
					if (!live.vulns && !live.sboms) {
						$scope.state.fallbackReason = $scope.state.errors.length ? $scope.state.errors[0].message : 'GUAC 응답 없음';
						useDemo();
					} else {
						$scope.state.mode = 'live';
						raw = live;
						runtime = liveRuntime;
						recompute();
					}
				}).finally(function () {
					$scope.state.loading = false;
					$scope.state.loadedAt = new Date();
				});
			};

			function useDemo() {
				$scope.state.mode = 'demo';
				raw = window.GUAC_SAMPLE;
				runtime = window.RUNTIME_SAMPLE;
				recompute();
			}
			$scope.useDemo = function () {
				$scope.state.fallbackReason = null;
				$scope.state.errors = [];
				useDemo();
			};

			function recompute() {
				var selected = $scope.selected && $scope.selected.pkg.purl;
				$scope.model = GuacModel.buildModel(raw, $scope.policy, runtime);
				var m = $scope.model;
				$scope.maxAppVulns = Math.max.apply(null, [1].concat(m.apps.map(function (a) { return a.counts.total; })));
				$scope.gateCounts = { pass: 0, warn: 0, fail: 0 };
				m.apps.forEach(function (a) { $scope.gateCounts[a.gate.status]++; });
				$scope.slsaCoverage = m.apps.filter(function (a) { return a.provenance; }).length;
				var scored = m.scorecards.map(function (s) { return s.score; });
				$scope.avgScore = scored.length ? scored.reduce(function (a, b) { return a + b; }, 0) / scored.length : null;
				$scope.selected = m.apps.filter(function (a) { return a.pkg.purl === selected; })[0] || null;
				$scope.runImpact();
			}

			/* ---------- interactions ---------- */

			$scope.select = function (app) {
				$scope.selected = $scope.selected === app ? null : app;
			};

			$scope.sevWidth = function (count) {
				return (count / $scope.maxAppVulns * 100) + '%';
			};

			// cached: returning fresh row objects from a function in ng-repeat would never settle the digest
			$scope.$watchGroup(['vulnFilter.text', 'vulnFilter.severity', 'model'], function () {
				$scope.vulnRowList = buildVulnRows();
			});

			function buildVulnRows() {
				if (!$scope.model) return [];
				var f = $scope.vulnFilter, text = f.text.toLowerCase();
				var rows = [];
				$scope.model.apps.forEach(function (app) {
					app.vulns.forEach(function (v) {
						if (f.severity && v.severity !== f.severity) return;
						if (text && (v.id + ' ' + v.pkg.purl + ' ' + app.pkg.name).toLowerCase().indexOf(text) < 0) return;
						rows.push({ app: app, v: v });
					});
				});
				var rank = { critical: 0, high: 1, medium: 2, low: 3, unknown: 4 };
				return rows.sort(function (a, b) {
					return rank[a.v.severity] - rank[b.v.severity] || (b.v.score || 0) - (a.v.score || 0);
				});
			}

			$scope.checkScore = function (sc, check) {
				var v = sc.checks[check];
				return v === undefined ? null : v;
			};

			$scope.heatStyle = function (score) {
				if (score === null || score < 0) return {};
				var steps = ['#cce3fd', '#b6d5f8', '#9dc8f7', '#84b9f3', '#6aabf1', '#519ced', '#338ced', '#257de0', '#2370cd', '#1b64be', '#1757ac'];
				return { background: steps[Math.round(score)], color: score >= 6 ? '#ffffff' : '#191919' };
			};

			/* blast radius: which apps pull in a package or are hit by a vulnerability id */
			$scope.runImpact = function () {
				var q = ($scope.impact.query || '').trim().toLowerCase();
				$scope.impact.results = [];
				if (!q || !$scope.model) return;
				$scope.model.apps.forEach(function (app) {
					var hits = [];
					app.vulns.forEach(function (v) {
						if (v.id.toLowerCase().indexOf(q) >= 0) {
							hits.push({ kind: 'vuln', label: v.id, pkg: v.pkg.purl, path: v.path.concat([v.pkg.name]), severity: v.severity });
						}
					});
					app.dependencies.forEach(function (d) {
						if (d.pkg.purl.toLowerCase().indexOf(q) >= 0) {
							hits.push({ kind: 'pkg', label: d.pkg.purl, pkg: d.pkg.purl, path: d.path.concat([d.pkg.name]), depth: d.depth });
						}
					});
					if (hits.length) $scope.impact.results.push({ app: app, hits: hits });
				});
			};
			$scope.impactFor = function (text) {
				$scope.impact.query = text;
				$scope.setTab('impact');
				$scope.runImpact();
			};

			/* ---------- supply-chain graph ---------- */

			var TYPE_LABEL = { source: '소스', builder: '빌드', artifact: '아티팩트', deploy: '배포', app: '애플리케이션', package: '패키지', vuln: '취약점' };

			$scope.runtimeFilter = { cluster: '', onlyRisk: false };
			$scope.runtimeRows = function () {
				var rt = $scope.model && $scope.model.runtime;
				if (!rt) return [];
				return rt.workloads.filter(function (w) {
					if ($scope.runtimeFilter.cluster && w.cluster !== $scope.runtimeFilter.cluster) return false;
					if ($scope.runtimeFilter.onlyRisk && w.app && w.app.gate.status === 'pass') return false;
					return true;
				});
			};
			$scope.runtimeStatus = function (w) {
				if (!w.digest) return { status: 'warn', label: '다이제스트 미확인' };
				if (!w.app) return { status: 'warn', label: 'GUAC 미등록 이미지' };
				return { status: w.app.gate.status, label: w.app.gate.status === 'fail' ? '차단 대상 운영 중' : w.app.gate.status === 'warn' ? '경고' : '통과' };
			};
			$scope.typeLabel = TYPE_LABEL;
			$scope.graphOpts = { app: '', hideVulns: false, riskOnly: false, zoom: 1 };

			$scope.$watchGroup(['model', 'graphOpts.app', 'graphOpts.hideVulns', 'graphOpts.riskOnly'], function () {
				var m = $scope.model;
				if (!m) return;
				if (!$scope.graphOpts.app || ($scope.graphOpts.app !== '*' && !m.apps.some(function (a) { return a.pkg.purl === $scope.graphOpts.app; }))) {
					$scope.graphOpts.app = m.apps.length ? m.apps[0].pkg.purl : '*';
				}
				var apps = $scope.graphOpts.app === '*' ? m.apps : m.apps.filter(function (a) { return a.pkg.purl === $scope.graphOpts.app; });
				$scope.graph = GuacModel.buildGraph(m, apps, {
					requireProvenance: $scope.policy.requireProvenance, minScorecard: $scope.policy.minScorecard,
					hideVulns: $scope.graphOpts.hideVulns, riskOnly: $scope.graphOpts.riskOnly
				});
				$scope.graphColumns = columnHeaders($scope.graph);
				$scope.graphFocus = null;
				$scope.graphSel = null;
				$timeout(fitGraph);
			});

			// scale the graph to the panel width (never above 100%)
			function fitGraph() {
				var wrap = document.querySelector('.graph-wrap');
				if (!wrap || !$scope.graph) return;
				$scope.graphOpts.zoom = Math.max(0.4, Math.min(1, (wrap.clientWidth - 2) / $scope.graph.width));
			}
			$scope.$watch('tab', function (t) { if (t === 'graph') $timeout(fitGraph); });

			function columnHeaders(g) {
				var pkgCols = 0;
				return g.columns.filter(function (c) { return c.type; }).map(function (c) {
					var label = c.type === 'package' ? (pkgCols++ ? '전이 의존성 (IsDependency)' : '직접 의존성 (IsDependency)')
						: { source: '소스 저장소 (HasSourceAt)', builder: '빌더 (HasSLSA)', artifact: '아티팩트 (IsOccurrence)',
							app: '애플리케이션 (HasSBOM)', vuln: '취약점 (CertifyVuln)', deploy: '운영 배포 (Kubernetes)' }[c.type];
					return { x: c.x, label: label };
				});
			}

			$scope.focusNode = function (n) {
				$scope.graphFocus = n ? GuacModel.connectedNodes($scope.graph, n.id) : ($scope.graphSel ? GuacModel.connectedNodes($scope.graph, $scope.graphSel.id) : null);
			};
			$scope.selectNode = function (n) {
				$scope.graphSel = $scope.graphSel === n ? null : n;
				$scope.focusNode($scope.graphSel);
			};
			$scope.edgeLit = function (e) {
				return $scope.graphFocus && $scope.graphFocus[e.from] && $scope.graphFocus[e.to];
			};
			$scope.chainEdge = function (e) {
				return !e.long && e.kind !== 'IsDependency' && e.kind !== 'CertifyVuln';
			};
			$scope.zoomGraph = function (f) {
				if (f === 'fit') return fitGraph();
				$scope.graphOpts.zoom = f ? Math.min(2, Math.max(0.3, $scope.graphOpts.zoom * f)) : 1;
			};
			$scope.showGraph = function (app) {
				$scope.graphOpts.app = app.pkg.purl;
				$scope.setTab('graph');
			};

			/* ---------- policy ---------- */

			$scope.applyPolicy = function () {
				$scope.policy.trustedBuilders = $scope.policyText.trustedBuilders.split('\n')
					.map(function (s) { return s.trim(); }).filter(Boolean);
				try { localStorage.setItem(POLICY_KEY, angular.toJson($scope.policy)); } catch (e) { /* storage disabled */ }
				recompute();
			};
			$scope.resetPolicy = function () {
				$scope.policy = angular.copy(DEFAULT_POLICY);
				$scope.policyText.trustedBuilders = $scope.policy.trustedBuilders.join('\n');
				$scope.applyPolicy();
			};

			function loadPolicy() {
				try {
					var stored = JSON.parse(localStorage.getItem(POLICY_KEY));
					if (stored) return angular.extend(angular.copy(DEFAULT_POLICY), stored);
				} catch (e) { /* ignore */ }
				return angular.copy(DEFAULT_POLICY);
			}

			$scope.exportGate = function () {
				var report = $scope.model.apps.map(function (a) {
					return {
						purl: a.pkg.purl, gate: a.gate.status, checks: a.gate.checks, vulnerabilities: a.counts,
						provenance: a.provenance ? { builder: a.provenance.builder, slsaVersion: a.provenance.version } : null,
						source: a.source, scorecard: a.scorecard ? a.scorecard.score : null
					};
				});
				var blob = new Blob([angular.toJson({ generatedAt: new Date(), mode: $scope.state.mode, policy: $scope.policy, apps: report }, true)],
					{ type: 'application/json' });
				var link = document.createElement('a');
				link.href = URL.createObjectURL(blob);
				link.download = 'supply-chain-gate.json';
				link.click();
			};

			$scope.refresh();
		}])
		.filter('short', function () {
			return function (s, n) {
				if (!s) return '';
				n = n || 40;
				return s.length > n ? s.substring(0, n - 1) + '…' : s;
			};
		})
		.filter('digest', function () {
			return function (d) {
				if (!d) return '';
				var i = d.indexOf(':');
				return i >= 0 ? d.substring(0, i + 13) + '…' : d.substring(0, 12) + '…';
			};
		});
})();
