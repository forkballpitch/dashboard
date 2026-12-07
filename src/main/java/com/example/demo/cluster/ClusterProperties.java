package com.example.demo.cluster;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;

/**
 * Kubernetes clusters whose running workloads are matched against GUAC.
 *
 * <pre>
 * clusters.in-cluster=auto                       # use the pod's own service account when running inside Kubernetes
 * clusters.targets[0].name=prod-kr
 * clusters.targets[0].api-server=https://10.0.0.1:6443
 * clusters.targets[0].token-file=/etc/clusters/prod-kr/token
 * clusters.targets[0].ca-file=/etc/clusters/prod-kr/ca.crt
 * clusters.targets[0].namespaces=payments,web    # optional, default: all namespaces
 * </pre>
 */
@Component
@ConfigurationProperties(prefix = "clusters")
public class ClusterProperties {

	/** "auto" (only when KUBERNETES_SERVICE_HOST is set), "true" or "false". */
	private String inCluster = "auto";
	private String inClusterName = "in-cluster";
	private int timeoutMs = 10000;
	private List<Target> targets = new ArrayList<>();

	public static class Target {
		private String name;
		private String apiServer;
		/** Bearer token; prefer tokenFile so rotated tokens are picked up. */
		private String token;
		private String tokenFile;
		private String caFile;
		private List<String> namespaces = new ArrayList<>();

		public String getName() { return name; }
		public void setName(String name) { this.name = name; }
		public String getApiServer() { return apiServer; }
		public void setApiServer(String apiServer) { this.apiServer = apiServer; }
		public String getToken() { return token; }
		public void setToken(String token) { this.token = token; }
		public String getTokenFile() { return tokenFile; }
		public void setTokenFile(String tokenFile) { this.tokenFile = tokenFile; }
		public String getCaFile() { return caFile; }
		public void setCaFile(String caFile) { this.caFile = caFile; }
		public List<String> getNamespaces() { return namespaces; }
		public void setNamespaces(List<String> namespaces) { this.namespaces = namespaces; }
	}

	public String getInCluster() { return inCluster; }
	public void setInCluster(String inCluster) { this.inCluster = inCluster; }
	public String getInClusterName() { return inClusterName; }
	public void setInClusterName(String inClusterName) { this.inClusterName = inClusterName; }
	public int getTimeoutMs() { return timeoutMs; }
	public void setTimeoutMs(int timeoutMs) { this.timeoutMs = timeoutMs; }
	public List<Target> getTargets() { return targets; }
	public void setTargets(List<Target> targets) { this.targets = targets; }
}
