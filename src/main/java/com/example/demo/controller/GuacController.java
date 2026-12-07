package com.example.demo.controller;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.HttpStatusCodeException;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestTemplate;

import java.io.IOException;
import java.util.regex.Pattern;

/**
 * Read-only proxy in front of the GUAC GraphQL endpoint.
 * <p>
 * The browser talks to this controller instead of GUAC directly, which avoids
 * CORS and keeps the GUAC endpoint off the public network. Mutations (GUAC's
 * ingest* operations) are rejected so the dashboard can never write to the graph.
 */
@RestController
@RequestMapping("/api/guac")
public class GuacController {

	private static final Pattern COMMENTS = Pattern.compile("#[^\\n\\r]*");
	private static final Pattern STRINGS = Pattern.compile("\"(?:\\\\.|[^\"\\\\])*\"");
	private static final Pattern MUTATION = Pattern.compile("(^|[\\s}])(mutation|subscription)\\b");

	private final ObjectMapper mapper = new ObjectMapper();
	private final RestTemplate rest;
	private final String endpoint;

	public GuacController(@Value("${guac.graphql.url:http://localhost:8080/query}") String endpoint,
			@Value("${guac.timeout.ms:15000}") int timeoutMs) {
		SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
		factory.setConnectTimeout(Math.min(timeoutMs, 5000));
		factory.setReadTimeout(timeoutMs);
		this.rest = new RestTemplate(factory);
		this.endpoint = endpoint;
	}

	@GetMapping("/config")
	public ObjectNode config() {
		ObjectNode node = mapper.createObjectNode();
		node.put("endpoint", endpoint);
		return node;
	}

	@PostMapping(value = "/query", produces = MediaType.APPLICATION_JSON_VALUE)
	public ResponseEntity<String> query(@RequestBody String body) {
		String query;
		try {
			JsonNode request = mapper.readTree(body);
			query = request.path("query").asText("");
		} catch (IOException e) {
			return error(HttpStatus.BAD_REQUEST, "Request body is not valid JSON");
		}
		if (query.trim().isEmpty()) {
			return error(HttpStatus.BAD_REQUEST, "Missing GraphQL query");
		}
		if (isWrite(query)) {
			return error(HttpStatus.FORBIDDEN, "Only read-only GraphQL queries are allowed");
		}

		HttpHeaders headers = new HttpHeaders();
		headers.setContentType(MediaType.APPLICATION_JSON);
		try {
			String result = rest.postForObject(endpoint, new HttpEntity<>(body, headers), String.class);
			return ResponseEntity.ok().contentType(MediaType.APPLICATION_JSON).body(result);
		} catch (HttpStatusCodeException e) {
			return ResponseEntity.status(e.getStatusCode()).contentType(MediaType.APPLICATION_JSON)
					.body(e.getResponseBodyAsString());
		} catch (RestClientException e) {
			return error(HttpStatus.BAD_GATEWAY, "GUAC unreachable at " + endpoint + ": " + e.getMessage());
		}
	}

	static boolean isWrite(String query) {
		String stripped = STRINGS.matcher(COMMENTS.matcher(query).replaceAll(" ")).replaceAll("\"\"");
		return MUTATION.matcher(stripped).find();
	}

	private ResponseEntity<String> error(HttpStatus status, String message) {
		ObjectNode root = mapper.createObjectNode();
		root.putArray("errors").addObject().put("message", message);
		return ResponseEntity.status(status).contentType(MediaType.APPLICATION_JSON).body(root.toString());
	}
}
