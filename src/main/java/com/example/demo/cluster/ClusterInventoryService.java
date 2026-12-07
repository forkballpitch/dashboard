package com.example.demo.cluster;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.stereotype.Service;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManagerFactory;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Lists running containers in each configured cluster through the Kubernetes API (read-only:
 * only {@code GET pods}) and reduces them to workloads with the image digest actually running.
 */
@Service
public class ClusterInventoryService {

	static final String SA_DIR = "/var/run/secrets/kubernetes.io/serviceaccount";
	private static final Pattern DIGEST = Pattern.compile("@?(sha256:[0-9a-f]{64})");
	private static final Pattern RS_HASH = Pattern.compile("^(.+)-[a-z0-9]{6,10}$");

	private final ClusterProperties props;
	private final ObjectMapper mapper = new ObjectMapper();

	public ClusterInventoryService(ClusterProperties props) {
		this.props = props;
	}

	public List<ClusterProperties.Target> targets() {
		List<ClusterProperties.Target> all = new ArrayList<>();
		String mode = props.getInCluster();
		boolean inCluster = "true".equalsIgnoreCase(mode)
				|| ("auto".equalsIgnoreCase(mode) && System.getenv("KUBERNETES_SERVICE_HOST") != null);
		if (inCluster) {
			ClusterProperties.Target t = new ClusterProperties.Target();
			t.setName(props.getInClusterName());
			t.setApiServer("https://kubernetes.default.svc");
			t.setTokenFile(SA_DIR + "/token");
			t.setCaFile(SA_DIR + "/ca.crt");
			all.add(t);
		}
		all.addAll(props.getTargets());
		return all;
	}

	public Map<String, Object> inventory() {
		List<Map<String, Object>> clusters = new ArrayList<>();
		for (ClusterProperties.Target t : targets()) {
			Map<String, Object> c = new LinkedHashMap<>();
			c.put("name", t.getName());
			try {
				c.put("workloads", workloads(t));
				c.put("ok", true);
			} catch (Exception e) {
				c.put("ok", false);
				c.put("error", e.getClass().getSimpleName() + ": " + e.getMessage());
			}
			clusters.add(c);
		}
		Map<String, Object> out = new LinkedHashMap<>();
		out.put("configured", !clusters.isEmpty());
		out.put("clusters", clusters);
		return out;
	}

	List<Map<String, Object>> workloads(ClusterProperties.Target t) throws IOException, GeneralSecurityException {
		Map<String, Map<String, Object>> byKey = new LinkedHashMap<>();
		List<String> paths = new ArrayList<>();
		if (t.getNamespaces() == null || t.getNamespaces().isEmpty()) {
			paths.add("/api/v1/pods");
		} else {
			for (String ns : t.getNamespaces()) paths.add("/api/v1/namespaces/" + ns.trim() + "/pods");
		}
		for (String path : paths) {
			String cont = null;
			do {
				String url = t.getApiServer().replaceAll("/+$", "") + path + "?limit=500"
						+ (cont != null ? "&continue=" + URLEncoder.encode(cont, "UTF-8") : "");
				JsonNode list = get(t, url);
				for (JsonNode pod : list.path("items")) collect(pod, byKey);
				cont = list.path("metadata").path("continue").asText("");
				if (cont.isEmpty()) cont = null;
			} while (cont != null);
		}
		return new ArrayList<>(byKey.values());
	}

	/** One row per (namespace, workload, container, digest), counting replicas. */
	@SuppressWarnings("unchecked")
	static void collect(JsonNode pod, Map<String, Map<String, Object>> byKey) {
		JsonNode meta = pod.path("metadata");
		String phase = pod.path("status").path("phase").asText("");
		if ("Succeeded".equals(phase) || "Failed".equals(phase)) return;
		String ns = meta.path("namespace").asText();
		String kind = "Pod", name = meta.path("name").asText();
		JsonNode owner = meta.path("ownerReferences").path(0);
		if (!owner.isMissingNode()) {
			kind = owner.path("kind").asText();
			name = owner.path("name").asText();
			Matcher m = RS_HASH.matcher(name);
			if ("ReplicaSet".equals(kind) && m.matches()) { kind = "Deployment"; name = m.group(1); }
		}
		Map<String, JsonNode> statuses = new LinkedHashMap<>();
		for (JsonNode s : pod.path("status").path("containerStatuses")) statuses.put(s.path("name").asText(), s);

		for (JsonNode c : pod.path("spec").path("containers")) {
			String container = c.path("name").asText();
			String image = c.path("image").asText();
			JsonNode st = statuses.get(container);
			String digest = digestOf(st == null ? "" : st.path("imageID").asText(""));
			if (digest == null) digest = digestOf(image);
			String key = ns + "/" + kind + "/" + name + "/" + container + "/" + digest;
			Map<String, Object> w = byKey.get(key);
			if (w == null) {
				w = new LinkedHashMap<>();
				w.put("namespace", ns);
				w.put("kind", kind);
				w.put("name", name);
				w.put("container", container);
				w.put("image", image);
				w.put("digest", digest);
				w.put("replicas", 0);
				w.put("ready", 0);
				byKey.put(key, w);
			}
			w.put("replicas", (Integer) w.get("replicas") + 1);
			if (st != null && st.path("ready").asBoolean(false)) w.put("ready", (Integer) w.get("ready") + 1);
		}
	}

	static String digestOf(String ref) {
		if (ref == null || !ref.contains("sha256:")) return null;
		// "sha256:..." alone is the local image config ID, not the registry digest GUAC knows
		if (ref.startsWith("sha256:")) return null;
		Matcher m = DIGEST.matcher(ref);
		return m.find() ? m.group(1) : null;
	}

	private JsonNode get(ClusterProperties.Target t, String url) throws IOException, GeneralSecurityException {
		HttpURLConnection conn = (HttpURLConnection) new URL(url).openConnection();
		conn.setConnectTimeout(Math.min(props.getTimeoutMs(), 5000));
		conn.setReadTimeout(props.getTimeoutMs());
		conn.setRequestProperty("Accept", "application/json");
		String token = token(t);
		if (token != null) conn.setRequestProperty("Authorization", "Bearer " + token);
		if (conn instanceof HttpsURLConnection && t.getCaFile() != null && !t.getCaFile().isEmpty()) {
			((HttpsURLConnection) conn).setSSLSocketFactory(trusting(t.getCaFile()));
		}
		int code = conn.getResponseCode();
		if (code != 200) {
			throw new IOException("HTTP " + code + " from " + url
					+ (code == 403 ? " (service account needs list on pods; see deploy/k8s/rbac.yaml)" : ""));
		}
		try (InputStream in = conn.getInputStream()) {
			return mapper.readTree(in);
		}
	}

	private static String token(ClusterProperties.Target t) throws IOException {
		if (t.getTokenFile() != null && !t.getTokenFile().isEmpty()) {
			return new String(Files.readAllBytes(Paths.get(t.getTokenFile())), StandardCharsets.UTF_8).trim();
		}
		return t.getToken() == null || t.getToken().isEmpty() ? null : t.getToken().trim();
	}

	private static SSLSocketFactory trusting(String caFile) throws IOException, GeneralSecurityException {
		KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
		ks.load(null, null);
		try (InputStream in = new FileInputStream(caFile)) {
			int i = 0;
			for (Certificate c : CertificateFactory.getInstance("X.509").generateCertificates(in)) {
				ks.setCertificateEntry("ca" + i++, c);
			}
		}
		TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
		tmf.init(ks);
		SSLContext ctx = SSLContext.getInstance("TLS");
		ctx.init(null, tmf.getTrustManagers(), null);
		return ctx.getSocketFactory();
	}
}
