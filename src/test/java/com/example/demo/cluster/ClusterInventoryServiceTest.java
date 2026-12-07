package com.example.demo.cluster;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.Test;

import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

public class ClusterInventoryServiceTest {

	private static final String D = "3b8e6d1f0c2a4e7b9d5f1c3a8e0b6d2f4a7c9e1b3d5f8a0c2e4b6d9f1a3c5e7b";

	@Test
	public void extractsRegistryDigests() {
		assertEquals("sha256:" + D, ClusterInventoryService.digestOf("docker-pullable://ghcr.io/acme/api@sha256:" + D));
		assertEquals("sha256:" + D, ClusterInventoryService.digestOf("ghcr.io/acme/api@sha256:" + D));
		assertNull("local image config id is not a registry digest", ClusterInventoryService.digestOf("sha256:" + D));
		assertNull(ClusterInventoryService.digestOf("ghcr.io/acme/api:v1"));
		assertNull(ClusterInventoryService.digestOf(""));
	}

	@Test
	public void groupsPodsIntoWorkloads() throws Exception {
		ObjectMapper m = new ObjectMapper();
		String pod = "{\"metadata\":{\"namespace\":\"pay\",\"name\":\"api-7c9f8b6d4-%s\",\"ownerReferences\":[{\"kind\":\"ReplicaSet\",\"name\":\"api-7c9f8b6d4\"}]},"
				+ "\"spec\":{\"containers\":[{\"name\":\"api\",\"image\":\"ghcr.io/acme/api:v1\"}]},"
				+ "\"status\":{\"phase\":\"Running\",\"containerStatuses\":[{\"name\":\"api\",\"ready\":%s,\"imageID\":\"ghcr.io/acme/api@sha256:" + D + "\"}]}}";
		String done = "{\"metadata\":{\"namespace\":\"jobs\",\"name\":\"x\"},\"spec\":{\"containers\":[{\"name\":\"m\",\"image\":\"m\"}]},\"status\":{\"phase\":\"Succeeded\"}}";

		Map<String, Map<String, Object>> rows = new LinkedHashMap<>();
		ClusterInventoryService.collect(m.readTree(String.format(pod, "aaaaa", "true")), rows);
		ClusterInventoryService.collect(m.readTree(String.format(pod, "bbbbb", "false")), rows);
		ClusterInventoryService.collect(m.readTree(done), rows);

		assertEquals(1, rows.size());
		Map<String, Object> w = rows.values().iterator().next();
		assertEquals("Deployment", w.get("kind"));
		assertEquals("api", w.get("name"));
		assertEquals("sha256:" + D, w.get("digest"));
		assertEquals(2, w.get("replicas"));
		assertEquals(1, w.get("ready"));
	}
}
