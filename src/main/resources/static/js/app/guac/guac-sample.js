/*
 * Demo data in the exact shape GUAC's GraphQL API returns. Used when the GUAC
 * server is not reachable so the screen can be explored without a backend.
 * Vulnerability IDs and scores are real public advisories for these versions.
 */
(function (global) {
	'use strict';

	function P(type, ns, name, version) {
		return { __typename: 'Package', type: type, namespaces: [{ namespace: ns, names: [{ name: name, versions: version ? [{ version: version }] : [] }] }] };
	}
	function S(ns, name) {
		return { __typename: 'Source', type: 'git', namespaces: [{ namespace: ns, names: [{ name: name, tag: null, commit: null }] }] };
	}
	function A(digest) { return { __typename: 'Artifact', algorithm: 'sha256', digest: digest }; }

	var BOOT = P('maven', 'com.example', 'bootdemo', '0.0.1-SNAPSHOT');
	var PAY = P('golang', 'github.com/acme', 'payments-api', 'v1.8.0');
	var WEB = P('npm', '@acme', 'web-portal', '3.2.0');

	var D = {
		springWeb: P('maven', 'org.springframework', 'spring-web', '4.3.8.RELEASE'),
		dataRest: P('maven', 'org.springframework.data', 'spring-data-rest-webmvc', '2.6.3.RELEASE'),
		jackson: P('maven', 'com.fasterxml.jackson.core', 'jackson-databind', '2.8.8'),
		tomcat: P('maven', 'org.apache.tomcat.embed', 'tomcat-embed-core', '8.5.14'),
		h2: P('maven', 'com.h2database', 'h2', '1.4.195'),
		snakeyaml: P('maven', 'org.yaml', 'snakeyaml', '1.17'),
		logback: P('maven', 'ch.qos.logback', 'logback-classic', '1.1.11'),
		hibernate: P('maven', 'org.hibernate', 'hibernate-core', '5.0.12.Final'),
		xnet: P('golang', 'golang.org/x', 'net', 'v0.17.0'),
		grpc: P('golang', 'google.golang.org', 'grpc', 'v1.59.0'),
		jwt: P('golang', 'github.com/golang-jwt/jwt', 'v4', 'v4.5.0'),
		testify: P('golang', 'github.com/stretchr', 'testify', 'v1.8.4'),
		eventStream: P('npm', '', 'event-stream', '3.3.6'),
		flatmap: P('npm', '', 'flatmap-stream', '0.1.1'),
		lodash: P('npm', '', 'lodash', '4.17.15'),
		axios: P('npm', '', 'axios', '0.21.0'),
		minimist: P('npm', '', 'minimist', '1.2.5'),
		react: P('npm', '', 'react', '18.2.0')
	};

	function dep(from, to, type) {
		return { package: from, dependencyPackage: to, versionRange: '', dependencyType: type || 'DIRECT' };
	}

	var deps = [
		dep(BOOT, D.springWeb), dep(BOOT, D.dataRest), dep(BOOT, D.h2), dep(BOOT, D.hibernate), dep(BOOT, D.tomcat),
		dep(D.springWeb, D.jackson, 'INDIRECT'), dep(D.dataRest, D.jackson, 'INDIRECT'),
		dep(BOOT, D.logback), dep(BOOT, D.snakeyaml),
		dep(PAY, D.grpc), dep(PAY, D.jwt), dep(PAY, D.testify), dep(D.grpc, D.xnet, 'INDIRECT'),
		dep(WEB, D.react), dep(WEB, D.axios), dep(WEB, D.lodash), dep(WEB, D.eventStream),
		dep(D.eventStream, D.flatmap, 'INDIRECT'), dep(D.flatmap, D.minimist, 'INDIRECT')
	];

	var SCANNER = { scannerUri: 'osv.dev', scannerVersion: '0.0.14', timeScanned: '2026-12-06T03:12:00Z', dbUri: '' };
	function vuln(pkg, id) {
		return { id: id, package: pkg, vulnerability: { type: id.indexOf('GHSA') === 0 ? 'ghsa' : 'cve', vulnerabilityIDs: [{ vulnerabilityID: id }] }, metadata: SCANNER };
	}
	var vulnList = [
		[D.jackson, 'CVE-2017-7525', 9.8], [D.jackson, 'CVE-2019-12384', 5.9],
		[D.h2, 'CVE-2021-42392', 9.8], [D.h2, 'CVE-2022-23221', 9.8],
		[D.tomcat, 'CVE-2020-1938', 9.8], [D.tomcat, 'CVE-2017-12617', 8.1],
		[D.snakeyaml, 'CVE-2022-1471', 9.8], [D.logback, 'CVE-2017-5929', 9.8],
		[D.springWeb, 'CVE-2018-15756', 7.5], [D.dataRest, 'CVE-2017-8046', 9.8],
		[D.hibernate, 'CVE-2019-14900', 6.5],
		[D.xnet, 'CVE-2023-44487', 7.5], [D.xnet, 'CVE-2023-45288', 7.5],
		[D.grpc, 'GHSA-M425-MQ94-257G', 7.5], [D.jwt, 'CVE-2024-51744', 3.1],
		[D.flatmap, 'GHSA-MH6F-8J2X-4483', 9.8], [D.lodash, 'CVE-2020-8203', 7.4],
		[D.lodash, 'CVE-2021-23337', 7.2], [D.axios, 'CVE-2021-3749', 7.5],
		[D.axios, 'CVE-2020-28168', 5.9], [D.minimist, 'CVE-2021-44906', 9.8]
	];

	var DIG = {
		boot: '9f2c1b7e4d0a8c6b5e3f1a2d7c9b8e6f4a1d3c5b7e9f0a2c4d6e8b1a3c5d7e9f',
		pay: '3b8e6d1f0c2a4e7b9d5f1c3a8e0b6d2f4a7c9e1b3d5f8a0c2e4b6d9f1a3c5e7b',
		web: 'c4e1a7d3b9f5e2c8a0d6b4f1e7c3a9d5b2f8e0c6a4d1b7f3e9c5a2d8b0f6e4c1'
	};

	function checks(obj) {
		return Object.keys(obj).map(function (k) { return { check: k, score: obj[k] }; });
	}

	function W(ns, kind, name, container, image, digest, replicas, ready) {
		return { namespace: ns, kind: kind, name: name, container: container, image: image,
			digest: digest ? 'sha256:' + digest : null, replicas: replicas, ready: ready === undefined ? replicas : ready };
	}

	/* same shape as GET /api/clusters/workloads */
	global.RUNTIME_SAMPLE = {
		configured: true,
		clusters: [
			{ name: 'prod-kr', ok: true, workloads: [
				W('payments', 'Deployment', 'payments-api', 'api', 'ghcr.io/acme/payments-api:v1.8.0', DIG.pay, 3),
				W('web', 'Deployment', 'web-portal', 'web', 'ghcr.io/acme/web-portal:3.2.0', DIG.web, 4),
				W('internal', 'Deployment', 'dashboard', 'app', 'registry.acme.io/dashboard:0.0.1-SNAPSHOT', DIG.boot, 2, 1),
				W('ingress-nginx', 'DaemonSet', 'ingress-nginx-controller', 'controller', 'registry.k8s.io/ingress-nginx/controller:v1.9.4',
					'5679a9a3bd4d5b3e1a2d0c8f7e6b4a39d2c1f0e8b7a6d5c4b3a291807f6e5d4c', 6)
			] },
			{ name: 'staging-kr', ok: true, workloads: [
				W('payments', 'Deployment', 'payments-api', 'api', 'ghcr.io/acme/payments-api:v1.8.0', DIG.pay, 1),
				W('web', 'Deployment', 'web-portal', 'web', 'ghcr.io/acme/web-portal:3.3.0-rc1',
					'e2b7c9a1d4f6083b5e7a9c1d3f5b7e9a0c2e4f6a8b0d2f4a6c8e0b2d4f6a8c0e', 1),
				W('debug', 'Pod', 'netshoot', 'netshoot', 'nicolaka/netshoot:latest', null, 1)
			] }
		]
	};

	global.GUAC_SAMPLE = {
		vulns: { CertifyVuln: vulnList.map(function (v) { return vuln(v[0], v[1]); }) },
		vulnMeta: {
			vulnerabilityMetadata: vulnList.map(function (v) {
				return { vulnerability: { type: 'cve', vulnerabilityIDs: [{ vulnerabilityID: v[1] }] }, scoreType: 'CVSSv3', scoreValue: v[2] };
			})
		},
		deps: { IsDependency: deps },
		sboms: {
			HasSBOM: [
				{ id: '1', subject: BOOT, uri: 'https://bitbucket.org/acme/dashboard/downloads/bom.json', algorithm: 'sha256', digest: 'b01', downloadLocation: '', knownSince: '2026-12-05T10:02:00Z', origin: 'cyclonedx-maven-plugin' },
				{ id: '2', subject: PAY, uri: 'https://github.com/acme/payments-api/releases/download/v1.8.0/sbom.spdx.json', algorithm: 'sha256', digest: 'b02', downloadLocation: '', knownSince: '2026-12-04T08:41:00Z', origin: 'syft' },
				{ id: '3', subject: WEB, uri: 'file:///ci/web-portal/sbom.cdx.json', algorithm: 'sha256', digest: 'b03', downloadLocation: '', knownSince: '2026-12-06T14:20:00Z', origin: 'cdxgen' }
			]
		},
		occurrences: {
			IsOccurrence: [
				{ subject: BOOT, artifact: A(DIG.boot) },
				{ subject: PAY, artifact: A(DIG.pay) },
				{ subject: WEB, artifact: A(DIG.web) }
			]
		},
		slsa: {
			HasSLSA: [
				{
					id: 's1', subject: A(DIG.pay), slsa: {
						builtFrom: [{ algorithm: 'sha1', digest: '7d1e0a9c3f5b2e8d4a6c1f0b9e3d7a5c2f8b4e1d' }],
						builtBy: { uri: 'https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml@refs/tags/v2.0.0' },
						buildType: 'https://github.com/slsa-framework/slsa-github-generator/generic@v1',
						slsaPredicate: [
							{ key: 'slsa.invocation.configSource.uri', value: 'git+https://github.com/acme/payments-api@refs/tags/v1.8.0' },
							{ key: 'slsa.invocation.configSource.entryPoint', value: '.github/workflows/release.yml' },
							{ key: 'slsa.metadata.reproducible', value: 'false' }
						],
						slsaVersion: 'v1.0', startedOn: '2026-12-04T08:30:11Z', finishedOn: '2026-12-04T08:39:54Z', origin: 'github-release'
					}
				},
				{
					id: 's2', subject: A(DIG.boot), slsa: {
						builtFrom: [{ algorithm: 'sha1', digest: 'ef5de51c2a9b7d3e1f0c8a6b4d2e9f7a5c3b1d0e' }],
						builtBy: { uri: 'https://bitbucket.org/acme/dashboard/addon/pipelines/runners/self-hosted-01' },
						buildType: 'https://bitbucket.org/pipelines/maven@v1',
						slsaPredicate: [
							{ key: 'slsa.invocation.configSource.uri', value: 'git+https://bitbucket.org/acme/dashboard@refs/heads/master' },
							{ key: 'slsa.invocation.configSource.entryPoint', value: 'bitbucket-pipelines.yml' },
							{ key: 'slsa.invocation.parameters.image', value: 'maven:3.3.9' }
						],
						slsaVersion: 'v0.2', startedOn: '2026-12-05T09:51:40Z', finishedOn: '2026-12-05T10:01:12Z', origin: 'in-toto'
					}
				}
			]
		},
		sourceAt: {
			HasSourceAt: [
				{ package: BOOT, source: S('bitbucket.org/acme', 'dashboard') },
				{ package: PAY, source: S('github.com/acme', 'payments-api') },
				{ package: WEB, source: S('github.com/acme', 'web-portal') }
			]
		},
		scorecards: {
			scorecards: [
				{ source: S('github.com/acme', 'payments-api'), scorecard: { timeScanned: '2026-12-06T00:00:00Z', aggregateScore: 8.4, scorecardVersion: 'v5.0.0',
					checks: checks({ 'Branch-Protection': 9, 'Code-Review': 10, 'Dangerous-Workflow': 10, 'Token-Permissions': 10, 'Pinned-Dependencies': 8, 'Signed-Releases': 10, 'SAST': 7, 'CI-Tests': 9, 'Vulnerabilities': 7, 'Dependency-Update-Tool': 10, 'Maintained': 10 }) } },
				{ source: S('github.com/acme', 'web-portal'), scorecard: { timeScanned: '2026-12-06T00:00:00Z', aggregateScore: 5.1, scorecardVersion: 'v5.0.0',
					checks: checks({ 'Branch-Protection': 3, 'Code-Review': 6, 'Dangerous-Workflow': 0, 'Token-Permissions': 0, 'Pinned-Dependencies': 2, 'Signed-Releases': -1, 'SAST': 0, 'CI-Tests': 8, 'Vulnerabilities': 2, 'Dependency-Update-Tool': 10, 'Maintained': 10 }) } },
				{ source: S('bitbucket.org/acme', 'dashboard'), scorecard: { timeScanned: '2026-12-06T00:00:00Z', aggregateScore: 4.2, scorecardVersion: 'v5.0.0',
					checks: checks({ 'Branch-Protection': 4, 'Code-Review': 3, 'Dangerous-Workflow': -1, 'Token-Permissions': -1, 'Pinned-Dependencies': 0, 'Signed-Releases': 0, 'SAST': 0, 'CI-Tests': 7, 'Vulnerabilities': 0, 'Dependency-Update-Tool': 0, 'Maintained': 6 }) } }
			]
		},
		bad: {
			CertifyBad: [
				{ id: 'b1', subject: D.eventStream, justification: '2018 공급망 공격: 탈취된 메인테이너 계정으로 flatmap-stream 악성 의존성 주입', knownSince: '2018-11-26T00:00:00Z', origin: 'security-team' },
				{ id: 'b2', subject: D.flatmap, justification: '암호화폐 지갑 탈취 페이로드 포함 (GHSA-mh6f-8j2x-4483)', knownSince: '2018-11-26T00:00:00Z', origin: 'security-team' }
			]
		}
	};
})(window);
