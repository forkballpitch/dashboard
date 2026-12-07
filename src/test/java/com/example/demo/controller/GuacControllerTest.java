package com.example.demo.controller;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class GuacControllerTest {

	@Test
	public void allowsReadQueries() {
		assertFalse(GuacController.isWrite("{ packages(pkgSpec: {}) { type } }"));
		assertFalse(GuacController.isWrite("query Q { CertifyVuln(certifyVulnSpec: {}) { id } }"));
		assertFalse(GuacController.isWrite("# a mutation in a comment\nquery { packages(pkgSpec: {}) { type } }"));
		assertFalse(GuacController.isWrite("query { packages(pkgSpec: {name: \"mutation x\"}) { type } }"));
	}

	@Test
	public void rejectsMutationsAndSubscriptions() {
		assertTrue(GuacController.isWrite("mutation { ingestPackage(pkg: {}) }"));
		assertTrue(GuacController.isWrite("  # comment\n mutation M { ingestPackage(pkg: {}) }"));
		assertTrue(GuacController.isWrite("query A { packages(pkgSpec: {}) { type } } mutation B { ingestPackage(pkg: {}) }"));
		assertTrue(GuacController.isWrite("subscription { x }"));
	}
}
