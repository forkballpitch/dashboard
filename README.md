# dashboard

Spring Boot demo app (users/skills, `/home`) plus a **CI/CD supply-chain security screen** built on
[GUAC](https://guac.sh) (Graph for Understanding Artifact Composition) at `/supply-chain`.

## CI/CD 공급망 보안 화면 (`/supply-chain`)

GUAC GraphQL에서 다음 데이터를 읽어 애플리케이션 단위로 묶어 보여줍니다.

| 탭 | GUAC 데이터 | 보는 것 |
|---|---|---|
| 릴리스 게이트 | 아래 전체 | 앱별 차단/경고/통과, 점검 항목, 의존성 트리 |
| 공급망 그래프 | 아래 전체 | 소스 → 빌더 → 아티팩트 → 앱 → 직접/전이 의존성 → 취약점 체인. 끊긴 연결(provenance·소스 매핑 없음)은 빨간 점선, 마우스오버 시 경로 강조, 클릭 시 상세 |
| 취약점 | `CertifyVuln`, `vulnerabilityMetadata` | CVE/GHSA, CVSS 심각도, 전이 의존성 유입 경로 |
| 빌드 출처 (SLSA) | `HasSLSA`, `IsOccurrence` | 아티팩트별 provenance 유무, 빌더 신뢰 여부, 빌드 정의 |
| 소스 보안 (Scorecard) | `scorecards`, `HasSourceAt` | OpenSSF Scorecard 히트맵 (Dangerous-Workflow, Token-Permissions, Pinned-Dependencies …) |
| 영향 분석 | `IsDependency` | CVE ID나 패키지로 영향받는 앱과 경로 찾기 (blast radius) |
| 정책 | – | 게이트 임계값·신뢰 빌더 편집 (브라우저에 저장) |

"애플리케이션"은 GUAC에 SBOM(`HasSBOM`)이 있는 패키지입니다. 앱의 취약점과 악성 컴포넌트(`CertifyBad`)는
`IsDependency`로 이어진 전이 의존성까지 포함해서 집계합니다.

기본 게이트 규칙:

- Critical 취약점이 허용치(기본 0)보다 많거나, 의존성 트리에 `CertifyBad` 컴포넌트가 있거나, SLSA provenance가 없으면 **차단**
- 위험한 CI 워크플로(Scorecard `Dangerous-Workflow` < 10)도 **차단**
- High 취약점이 허용치(기본 5)보다 많거나, 빌더가 신뢰 목록에 없거나, Scorecard가 기준(기본 6) 미만이면 **경고**

GUAC에 연결할 수 없으면 화면은 데모 데이터(`js/app/guac/guac-sample.js`)로 전환하고 상단에 이유를 표시합니다.

### 실행

```bash
# 1. GUAC 띄우기 (GraphQL: http://localhost:8080/query)
#    https://docs.guac.sh/setup/ 의 docker compose 사용

# 2. SBOM 수집
mvn org.cyclonedx:cyclonedx-maven-plugin:2.7.9:makeAggregateBom -DoutputFormat=json -DoutputName=bom
guacone collect files target/bom.json --add-vuln-on-ingest
guacone certifier osv            # 취약점 인증 갱신
guacone collect scorecard ...    # (선택) OpenSSF Scorecard

# 3. 대시보드 (GUAC와 포트가 겹치지 않도록 8090)
GUAC_GRAPHQL_URL=http://localhost:8080/query mvn spring-boot:run
open http://localhost:8090/supply-chain
```

설정 (`application.properties` 또는 환경변수):

| 속성 | 환경변수 | 기본값 |
|---|---|---|
| `server.port` | `PORT` | `8090` |
| `guac.graphql.url` | `GUAC_GRAPHQL_URL` | `http://localhost:8080/query` |
| `guac.timeout.ms` | – | `15000` |

브라우저는 GUAC에 직접 붙지 않고 `/api/guac/query` 프록시를 거칩니다. 프록시는 읽기 전용이라
`mutation`/`subscription`(GUAC의 `ingest*`)은 403으로 거부합니다.

> 이 프로젝트는 Java 8 대상(Spring Boot 1.5)입니다. JDK 17+에서 실행하려면
> `--add-opens java.base/java.lang=ALL-UNNAMED --add-opens java.base/java.lang.invoke=ALL-UNNAMED`가 필요합니다.

### CI 게이트

`scripts/supply-chain-gate.js`는 화면과 같은 쿼리·규칙(`guac-queries.js`)으로 판정하고, 차단이면 exit 1을 반환합니다 (Node 18+).

```bash
GUAC_GRAPHQL_URL=http://guac:8080/query node scripts/supply-chain-gate.js pkg:maven/com.example/bootdemo
# --strict 이면 경고도 실패 처리. 정책: MAX_CRITICAL, MAX_HIGH, MIN_SCORECARD, REQUIRE_PROVENANCE, TRUSTED_BUILDERS
```

`bitbucket-pipelines.yml`은 빌드 → CycloneDX SBOM 생성 → `guacone`으로 GUAC 수집 → 게이트 순서로 돕니다.
저장소 변수 `GUAC_GRAPHQL_URL`이 없으면 GUAC 단계는 건너뛰고, `GATE_ENFORCE=true`일 때만 게이트 실패가 빌드를 막습니다.
