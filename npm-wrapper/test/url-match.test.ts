import { test } from 'node:test';
import assert from 'node:assert/strict';
import { isUrlOnHost, isUrlOnDomain } from './url-match.js';

test("isUrlOnHost accepts the real host and rejects lookalikes", () => {
    assert.equal(isUrlOnHost("https://example.com/v1/detect", "https:", "example.com"), true);
    assert.equal(isUrlOnHost("https://EXAMPLE.com:443/x", "https:", "example.com"), true);
    for (const bad of ["https://evil-example.com/", "https://example.com.evil.net/", "https://evil.net/?x=example.com",
        "https://evil.net/example.com", "https://user@evil.net/#example.com", "http://example.com/", "example.com", ""]) {
        assert.equal(isUrlOnHost(bad, "https:", "example.com"), false, bad);
    }
    assert.equal(isUrlOnHost("https://example.com:8443/", "https:", "example.com", ""), false, "port is checked when given");
});

test("isUrlOnDomain enforces a dot boundary", () => {
    assert.equal(isUrlOnDomain("https://api.example.com/", "example.com"), true);
    assert.equal(isUrlOnDomain("https://example.com/", "example.com"), true);
    for (const bad of ["https://evil-example.com/", "https://example.com.evil.net/", "https://evil.net/?x=example.com"]) {
        assert.equal(isUrlOnDomain(bad, "example.com"), false, bad);
    }
});
