package com.example.demo.cluster;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api/clusters")
public class ClusterController {

	private final ClusterInventoryService inventory;

	public ClusterController(ClusterInventoryService inventory) {
		this.inventory = inventory;
	}

	/** Running workloads per cluster with the image digest each container is actually running. */
	@GetMapping("/workloads")
	public Map<String, Object> workloads() {
		return inventory.inventory();
	}
}
