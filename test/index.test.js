/**
 * jwt-explain test suite
 * Comprehensive tests for JWT decoding and explanation
 */

'use strict';

const { test, describe } = require('node:test');
const assert = require('node:assert/strict');

const {
  decode,
  validate,
  explain,
  format,
  isExpired,
  getTimeUntilExpiry,
  createUnsigned,
  base64UrlDecode,
  base64UrlEncode,
  getRegisteredClaims,
  getCommonClaims,
  getAlgorithms,
  explainClaim,
  REGISTERED_CLAIMS,
  COMMON_CLAIMS,
  ALGORITHMS
} = require('../src/index.js');

// Test JWT tokens
const TEST_TOKENS = {
  // Valid HS256 signed token (signature is fake but structure is valid)
  basic: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',

  // Token with expiration in the past
  expired: createExpiredToken(),

  // Token with expiration in the future
  notExpired: createFutureToken(),

  // Token with no expiration
  noExpiry: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0.Gfx6VO9tcxwk6xqx9yYzSfebfeakZp5JYIgP_edcw_A',

  // Token with many claims
  fullClaims: createFullClaimsToken()
};

function createExpiredToken() {
  const now = Math.floor(Date.now() / 1000);
  return createUnsigned({
    sub: 'user123',
    exp: now - 3600, // 1 hour ago
    iat: now - 7200
  });
}

function createFutureToken() {
  const now = Math.floor(Date.now() / 1000);
  return createUnsigned({
    sub: 'user123',
    exp: now + 3600, // 1 hour from now
    iat: now
  });
}

function createFullClaimsToken() {
  const now = Math.floor(Date.now() / 1000);
  return createUnsigned({
    iss: 'https://auth.example.com',
    sub: 'user123',
    aud: 'https://api.example.com',
    exp: now + 3600,
    nbf: now,
    iat: now,
    jti: 'unique-token-id-123',
    name: 'John Doe',
    email: 'john@example.com',
    email_verified: true,
    roles: ['admin', 'user'],
    permissions: ['read', 'write'],
    custom_claim: 'custom_value'
  });
}

// ============================================================================
// base64UrlDecode() / base64UrlEncode() tests
// ============================================================================

describe('base64UrlDecode()', () => {
  test('decodes standard base64url string', () => {
    const encoded = base64UrlEncode('Hello World');
    const decoded = base64UrlDecode(encoded);
    assert.equal(decoded, 'Hello World');
  });

  test('handles URL-safe characters', () => {
    // Standard base64 uses + and /, base64url uses - and _
    const result = base64UrlDecode('SGVsbG8tV29ybGRf');
    assert.ok(result);
  });

  test('handles missing padding', () => {
    // base64url omits padding, should still decode
    const noPadding = base64UrlEncode('test');
    assert.ok(!noPadding.includes('='));
    const decoded = base64UrlDecode(noPadding);
    assert.equal(decoded, 'test');
  });

  test('decodes JSON objects', () => {
    const obj = { foo: 'bar' };
    const encoded = base64UrlEncode(JSON.stringify(obj));
    const decoded = JSON.parse(base64UrlDecode(encoded));
    assert.deepEqual(decoded, obj);
  });
});

describe('base64UrlEncode()', () => {
  test('encodes string to base64url', () => {
    const result = base64UrlEncode('Hello World');
    assert.ok(typeof result === 'string');
    assert.ok(!result.includes('+'));
    assert.ok(!result.includes('/'));
    assert.ok(!result.includes('='));
  });

  test('round-trips with decode', () => {
    const original = 'This is a test message with special chars: +/=';
    const encoded = base64UrlEncode(original);
    const decoded = base64UrlDecode(encoded);
    assert.equal(decoded, original);
  });
});

// ============================================================================
// decode() tests
// ============================================================================

describe('decode()', () => {
  test('decodes valid JWT', () => {
    const result = decode(TEST_TOKENS.basic);
    assert.ok(result);
    assert.ok(result.header);
    assert.ok(result.payload);
    assert.ok(result.signature);
  });

  test('extracts header correctly', () => {
    const result = decode(TEST_TOKENS.basic);
    assert.equal(result.header.alg, 'HS256');
    assert.equal(result.header.typ, 'JWT');
  });

  test('extracts payload correctly', () => {
    const result = decode(TEST_TOKENS.basic);
    assert.equal(result.payload.sub, '1234567890');
    assert.equal(result.payload.name, 'John Doe');
  });

  test('strips Bearer prefix', () => {
    const result = decode('Bearer ' + TEST_TOKENS.basic);
    assert.ok(result);
    assert.equal(result.payload.sub, '1234567890');
  });

  test('strips bearer prefix (lowercase)', () => {
    const result = decode('bearer ' + TEST_TOKENS.basic);
    assert.ok(result);
  });

  test('returns null for invalid token', () => {
    assert.equal(decode('not.a.token'), null);
    assert.equal(decode('invalid'), null);
    assert.equal(decode(''), null);
    assert.equal(decode(null), null);
    assert.equal(decode(undefined), null);
  });

  test('returns null for token with wrong number of parts', () => {
    assert.equal(decode('one.two'), null);
    assert.equal(decode('one.two.three.four'), null);
  });

  test('returns null for token with invalid JSON', () => {
    const invalidHeader = base64UrlEncode('not json');
    const validPayload = base64UrlEncode('{"sub":"test"}');
    assert.equal(decode(`${invalidHeader}.${validPayload}.sig`), null);
  });

  test('preserves original token', () => {
    const result = decode(TEST_TOKENS.basic);
    assert.equal(result.token, TEST_TOKENS.basic);
  });

  test('includes raw parts', () => {
    const result = decode(TEST_TOKENS.basic);
    assert.ok(result.parts.header);
    assert.ok(result.parts.payload);
    assert.ok(result.parts.signature);
    assert.equal(result.parts.header + '.' + result.parts.payload + '.' + result.parts.signature, TEST_TOKENS.basic);
  });
});

// ============================================================================
// validate() tests
// ============================================================================

describe('validate()', () => {
  test('validates correct JWT structure', () => {
    const result = validate(TEST_TOKENS.basic);
    assert.equal(result.valid, true);
    assert.equal(result.errors.length, 0);
  });

  test('detects missing parts', () => {
    const result = validate('one.two');
    assert.equal(result.valid, false);
    assert.ok(result.errors.some(e => e.includes('3 parts')));
  });

  test('detects invalid base64url characters', () => {
    const result = validate('a!b.c@d.e#f');
    assert.equal(result.valid, false);
    assert.ok(result.errors.some(e => e.includes('invalid base64url')));
  });

  test('detects missing algorithm', () => {
    const noAlg = base64UrlEncode('{"typ":"JWT"}');
    const payload = base64UrlEncode('{"sub":"test"}');
    const result = validate(`${noAlg}.${payload}.sig`);
    assert.equal(result.valid, false);
    assert.ok(result.errors.some(e => e.includes('alg')));
  });

  test('warns about none algorithm', () => {
    // Create a fresh token with alg: none
    const noneToken = createUnsigned({ sub: 'test' });
    const result = validate(noneToken);
    // none alg is valid but should warn
    assert.ok(result.warnings.some(w => w.includes('none') || w.includes('unsigned')));
  });

  test('warns about missing typ', () => {
    const noTyp = base64UrlEncode('{"alg":"HS256"}');
    const payload = base64UrlEncode('{"sub":"test"}');
    const result = validate(`${noTyp}.${payload}.sig`);
    assert.ok(result.warnings.some(w => w.includes('typ')));
  });

  test('warns about expired token', () => {
    const result = validate(TEST_TOKENS.expired);
    assert.ok(result.warnings.some(w => w.includes('expired')));
  });

  test('warns about no expiration', () => {
    const result = validate(TEST_TOKENS.noExpiry);
    assert.ok(result.warnings.some(w => w.includes('expiration')));
  });

  test('detects future iat', () => {
    const now = Math.floor(Date.now() / 1000);
    const token = createUnsigned({ iat: now + 3600 });
    const result = validate(token);
    assert.ok(result.warnings.some(w => w.includes('future')));
  });

  test('detects nbf in future', () => {
    const now = Math.floor(Date.now() / 1000);
    const token = createUnsigned({ nbf: now + 3600, exp: now + 7200 });
    const result = validate(token);
    assert.ok(result.warnings.some(w => w.includes('not yet valid')));
  });

  test('returns errors and warnings arrays', () => {
    const result = validate(TEST_TOKENS.basic);
    assert.ok(Array.isArray(result.errors));
    assert.ok(Array.isArray(result.warnings));
  });
});

// ============================================================================
// isExpired() tests
// ============================================================================

describe('isExpired()', () => {
  test('detects expired token', () => {
    const result = isExpired(TEST_TOKENS.expired);
    assert.equal(result.expired, true);
  });

  test('detects non-expired token', () => {
    const result = isExpired(TEST_TOKENS.notExpired);
    assert.equal(result.expired, false);
  });

  test('handles token with no expiration', () => {
    const result = isExpired(TEST_TOKENS.noExpiry);
    assert.equal(result.expired, false);
    assert.equal(result.neverExpires, true);
  });

  test('returns expiresAt date', () => {
    const result = isExpired(TEST_TOKENS.notExpired);
    assert.ok(result.expiresAt instanceof Date);
  });

  test('returns expiresIn for valid token', () => {
    const result = isExpired(TEST_TOKENS.notExpired);
    assert.ok(typeof result.expiresIn === 'number');
    assert.ok(result.expiresIn > 0);
  });

  test('returns expiredAgo for expired token', () => {
    const result = isExpired(TEST_TOKENS.expired);
    assert.ok(typeof result.expiredAgo === 'number');
    assert.ok(result.expiredAgo > 0);
  });

  test('returns error for invalid token', () => {
    const result = isExpired('invalid');
    assert.ok(result.error);
    assert.equal(result.expired, null);
  });
});

// ============================================================================
// getTimeUntilExpiry() tests
// ============================================================================

describe('getTimeUntilExpiry()', () => {
  test('returns time until expiry for valid token', () => {
    const result = getTimeUntilExpiry(TEST_TOKENS.notExpired);
    assert.equal(result.expired, false);
    assert.ok(result.expiresIn > 0);
    assert.ok(result.expiresInText);
  });

  test('returns time since expiry for expired token', () => {
    const result = getTimeUntilExpiry(TEST_TOKENS.expired);
    assert.equal(result.expired, true);
    assert.ok(result.expiredAgo > 0);
    assert.ok(result.expiredAgoText);
  });

  test('handles token with no expiration', () => {
    const result = getTimeUntilExpiry(TEST_TOKENS.noExpiry);
    assert.equal(result.neverExpires, true);
  });

  test('formats time in human-readable format', () => {
    const result = getTimeUntilExpiry(TEST_TOKENS.notExpired);
    assert.ok(result.expiresInText.includes('hour') || result.expiresInText.includes('minute'));
  });
});

// ============================================================================
// explainClaim() tests
// ============================================================================

describe('explainClaim()', () => {
  test('explains registered claims', () => {
    const result = explainClaim('iss', 'https://auth.example.com');
    assert.equal(result.isRegistered, true);
    assert.equal(result.name, 'Issuer');
    assert.ok(result.description);
  });

  test('explains common claims', () => {
    const result = explainClaim('email', 'user@example.com');
    assert.equal(result.isCommon, true);
    assert.equal(result.name, 'Email');
  });

  test('handles custom claims', () => {
    const result = explainClaim('custom_field', 'value');
    assert.equal(result.isRegistered, false);
    assert.equal(result.isCommon, false);
    assert.equal(result.name, 'custom_field');
    assert.equal(result.description, 'Custom claim');
  });

  test('formats date claims', () => {
    const now = Math.floor(Date.now() / 1000);
    const result = explainClaim('exp', now);
    assert.ok(result.dateValue instanceof Date);
    assert.ok(result.dateFormatted);
  });

  test('preserves original value', () => {
    const result = explainClaim('sub', 'user123');
    assert.equal(result.value, 'user123');
  });

  test('formats object values', () => {
    const result = explainClaim('data', { foo: 'bar' });
    assert.equal(result.displayValue, '{"foo":"bar"}');
  });
});

// ============================================================================
// explain() tests
// ============================================================================

describe('explain()', () => {
  test('explains valid JWT', () => {
    const result = explain(TEST_TOKENS.basic);
    assert.equal(result.valid, true);
    assert.ok(result.summary);
    assert.ok(result.header);
    assert.ok(result.claims);
  });

  test('returns error for invalid JWT', () => {
    const result = explain('invalid');
    assert.equal(result.valid, false);
    assert.ok(result.error);
  });

  test('includes algorithm explanation', () => {
    const result = explain(TEST_TOKENS.basic);
    assert.equal(result.header.algorithm.value, 'HS256');
    assert.ok(result.header.algorithm.description);
  });

  test('includes validation result', () => {
    const result = explain(TEST_TOKENS.basic);
    assert.ok(result.validation);
    assert.ok(Array.isArray(result.validation.errors));
    assert.ok(Array.isArray(result.validation.warnings));
  });

  test('includes expiry information', () => {
    const result = explain(TEST_TOKENS.notExpired);
    assert.ok(result.expiry);
    assert.equal(result.expiry.expired, false);
  });

  test('includes claims list', () => {
    const result = explain(TEST_TOKENS.fullClaims);
    assert.ok(result.claims.length > 0);
    assert.ok(result.claims.some(c => c.key === 'sub'));
    assert.ok(result.claims.some(c => c.key === 'iss'));
  });

  test('sorts claims: registered, common, custom', () => {
    const result = explain(TEST_TOKENS.fullClaims);
    const registeredIndex = result.claims.findIndex(c => c.key === 'iss');
    const commonIndex = result.claims.findIndex(c => c.key === 'email');
    const customIndex = result.claims.findIndex(c => c.key === 'custom_claim');
    assert.ok(registeredIndex < commonIndex);
    assert.ok(commonIndex < customIndex);
  });

  test('generates summary', () => {
    const result = explain(TEST_TOKENS.fullClaims);
    assert.ok(result.summary.includes('user123')); // subject
    assert.ok(result.summary.includes('auth.example.com')); // issuer
  });

  test('includes decoded token', () => {
    const result = explain(TEST_TOKENS.basic);
    assert.ok(result.decoded);
    assert.ok(result.decoded.header);
    assert.ok(result.decoded.payload);
  });
});

// ============================================================================
// format() tests
// ============================================================================

describe('format()', () => {
  test('formats valid result', () => {
    const result = explain(TEST_TOKENS.basic);
    const formatted = format(result);
    assert.ok(formatted.includes('JWT Token'));
    assert.ok(formatted.includes('Summary'));
  });

  test('formats error result', () => {
    const result = explain('invalid');
    const formatted = format(result);
    assert.ok(formatted.includes('Error'));
  });

  test('respects color option', () => {
    const result = explain(TEST_TOKENS.basic);
    const withColor = format(result, { color: true });
    const withoutColor = format(result, { color: false });
    assert.ok(withColor.includes('\x1b['));
    assert.ok(!withoutColor.includes('\x1b['));
  });

  test('shows more info in detailed mode', () => {
    const result = explain(TEST_TOKENS.basic);
    const simple = format(result, { detailed: false });
    const detailed = format(result, { detailed: true });
    assert.ok(detailed.length > simple.length);
    assert.ok(detailed.includes('Raw Parts'));
  });

  test('shows validation warnings', () => {
    const result = explain(TEST_TOKENS.expired);
    const formatted = format(result);
    assert.ok(formatted.includes('expired'));
  });

  test('shows expiration status', () => {
    const result = explain(TEST_TOKENS.notExpired);
    const formatted = format(result);
    assert.ok(formatted.includes('Expiration'));
  });
});

// ============================================================================
// createUnsigned() tests
// ============================================================================

describe('createUnsigned()', () => {
  test('creates valid JWT structure', () => {
    const token = createUnsigned({ sub: 'test' });
    const parts = token.split('.');
    assert.equal(parts.length, 3);
  });

  test('sets alg to none', () => {
    const token = createUnsigned({ sub: 'test' });
    const decoded = decode(token);
    assert.equal(decoded.header.alg, 'none');
  });

  test('sets typ to JWT', () => {
    const token = createUnsigned({ sub: 'test' });
    const decoded = decode(token);
    assert.equal(decoded.header.typ, 'JWT');
  });

  test('includes payload claims', () => {
    const token = createUnsigned({ sub: 'user123', name: 'Test User' });
    const decoded = decode(token);
    assert.equal(decoded.payload.sub, 'user123');
    assert.equal(decoded.payload.name, 'Test User');
  });

  test('allows custom header fields', () => {
    const token = createUnsigned({ sub: 'test' }, { kid: 'key-123' });
    const decoded = decode(token);
    assert.equal(decoded.header.kid, 'key-123');
  });

  test('has empty signature', () => {
    const token = createUnsigned({ sub: 'test' });
    const parts = token.split('.');
    assert.equal(parts[2], '');
  });
});

// ============================================================================
// Constants tests
// ============================================================================

describe('REGISTERED_CLAIMS', () => {
  test('includes all standard claims', () => {
    assert.ok(REGISTERED_CLAIMS.iss);
    assert.ok(REGISTERED_CLAIMS.sub);
    assert.ok(REGISTERED_CLAIMS.aud);
    assert.ok(REGISTERED_CLAIMS.exp);
    assert.ok(REGISTERED_CLAIMS.nbf);
    assert.ok(REGISTERED_CLAIMS.iat);
    assert.ok(REGISTERED_CLAIMS.jti);
  });

  test('has name and description for each claim', () => {
    for (const [key, info] of Object.entries(REGISTERED_CLAIMS)) {
      assert.ok(info.name, `${key} missing name`);
      assert.ok(info.description, `${key} missing description`);
    }
  });

  test('marks date claims', () => {
    assert.equal(REGISTERED_CLAIMS.exp.isDate, true);
    assert.equal(REGISTERED_CLAIMS.iat.isDate, true);
    assert.equal(REGISTERED_CLAIMS.nbf.isDate, true);
  });
});

describe('COMMON_CLAIMS', () => {
  test('includes common OpenID Connect claims', () => {
    assert.ok(COMMON_CLAIMS.name);
    assert.ok(COMMON_CLAIMS.email);
    assert.ok(COMMON_CLAIMS.email_verified);
    assert.ok(COMMON_CLAIMS.picture);
  });

  test('includes auth-related claims', () => {
    assert.ok(COMMON_CLAIMS.scope);
    assert.ok(COMMON_CLAIMS.roles);
    assert.ok(COMMON_CLAIMS.permissions);
  });
});

describe('ALGORITHMS', () => {
  test('includes HMAC algorithms', () => {
    assert.ok(ALGORITHMS.HS256);
    assert.ok(ALGORITHMS.HS384);
    assert.ok(ALGORITHMS.HS512);
  });

  test('includes RSA algorithms', () => {
    assert.ok(ALGORITHMS.RS256);
    assert.ok(ALGORITHMS.RS384);
    assert.ok(ALGORITHMS.RS512);
  });

  test('includes ECDSA algorithms', () => {
    assert.ok(ALGORITHMS.ES256);
    assert.ok(ALGORITHMS.ES384);
    assert.ok(ALGORITHMS.ES512);
  });

  test('includes none algorithm', () => {
    assert.ok(ALGORITHMS.none);
    assert.equal(ALGORITHMS.none.type, 'none');
  });

  test('categorizes by type', () => {
    assert.equal(ALGORITHMS.HS256.type, 'symmetric');
    assert.equal(ALGORITHMS.RS256.type, 'asymmetric');
    assert.equal(ALGORITHMS.ES256.type, 'asymmetric');
  });
});

describe('getRegisteredClaims()', () => {
  test('returns a copy of registered claims', () => {
    const claims = getRegisteredClaims();
    assert.deepEqual(Object.keys(claims), Object.keys(REGISTERED_CLAIMS));
    claims.test = 'modified';
    assert.ok(!REGISTERED_CLAIMS.test);
  });
});

describe('getCommonClaims()', () => {
  test('returns a copy of common claims', () => {
    const claims = getCommonClaims();
    assert.deepEqual(Object.keys(claims), Object.keys(COMMON_CLAIMS));
  });
});

describe('getAlgorithms()', () => {
  test('returns a copy of algorithms', () => {
    const algs = getAlgorithms();
    assert.deepEqual(Object.keys(algs), Object.keys(ALGORITHMS));
  });
});

// ============================================================================
// Edge cases and special tokens
// ============================================================================

describe('Edge cases', () => {
  test('handles token with whitespace', () => {
    const result = decode('  ' + TEST_TOKENS.basic + '  ');
    assert.ok(result);
  });

  test('handles token with multiple Bearer prefixes', () => {
    // Should only strip one
    const result = decode('Bearer Bearer ' + TEST_TOKENS.basic);
    // After stripping "Bearer ", we have "Bearer eyJ..." which is invalid
    assert.equal(result, null);
  });

  test('handles empty payload', () => {
    const token = createUnsigned({});
    const decoded = decode(token);
    assert.ok(decoded);
    assert.deepEqual(decoded.payload, {});
  });

  test('handles nested objects in payload', () => {
    const token = createUnsigned({
      user: { id: 123, name: 'Test' },
      permissions: ['read', 'write']
    });
    const decoded = decode(token);
    assert.deepEqual(decoded.payload.user, { id: 123, name: 'Test' });
    assert.deepEqual(decoded.payload.permissions, ['read', 'write']);
  });

  test('handles unicode in claims', () => {
    const token = createUnsigned({ name: 'Tst', city: '' });
    const decoded = decode(token);
    assert.equal(decoded.payload.name, 'Tst');
    assert.equal(decoded.payload.city, '');
  });

  test('handles very large payload', () => {
    const largeData = { data: 'x'.repeat(10000) };
    const token = createUnsigned(largeData);
    const decoded = decode(token);
    assert.equal(decoded.payload.data.length, 10000);
  });

  test('handles numeric string claims', () => {
    const token = createUnsigned({ userId: '123456789' });
    const decoded = decode(token);
    assert.equal(decoded.payload.userId, '123456789');
  });

  test('handles boolean claims', () => {
    const token = createUnsigned({ isAdmin: true, isBlocked: false });
    const decoded = decode(token);
    assert.equal(decoded.payload.isAdmin, true);
    assert.equal(decoded.payload.isBlocked, false);
  });

  test('handles null claims', () => {
    const token = createUnsigned({ data: null });
    const decoded = decode(token);
    assert.equal(decoded.payload.data, null);
  });
});

// ============================================================================
// Real-world JWT examples
// ============================================================================

describe('Real-world JWT patterns', () => {
  test('Auth0 style token', () => {
    const now = Math.floor(Date.now() / 1000);
    const token = createUnsigned({
      iss: 'https://example.auth0.com/',
      sub: 'auth0|123456',
      aud: ['https://api.example.com', 'https://example.auth0.com/userinfo'],
      azp: 'client_id_123',
      exp: now + 86400,
      iat: now,
      scope: 'openid profile email'
    }, { alg: 'RS256', typ: 'JWT', kid: 'key-123' });

    const result = explain(token);
    assert.equal(result.valid, true);
    assert.ok(result.summary.includes('auth0'));
  });

  test('Google ID token style', () => {
    const now = Math.floor(Date.now() / 1000);
    const token = createUnsigned({
      iss: 'https://accounts.google.com',
      azp: 'client_id.apps.googleusercontent.com',
      aud: 'client_id.apps.googleusercontent.com',
      sub: '123456789',
      email: 'user@gmail.com',
      email_verified: true,
      name: 'John Doe',
      picture: 'https://lh3.googleusercontent.com/photo.jpg',
      given_name: 'John',
      family_name: 'Doe',
      locale: 'en',
      iat: now,
      exp: now + 3600
    });

    const result = explain(token);
    assert.equal(result.valid, true);
    const emailClaim = result.claims.find(c => c.key === 'email');
    assert.ok(emailClaim);
  });

  test('AWS Cognito style token', () => {
    const now = Math.floor(Date.now() / 1000);
    const token = createUnsigned({
      sub: '12345678-1234-1234-1234-123456789012',
      'cognito:groups': ['admins', 'users'],
      event_id: 'event-123',
      token_use: 'access',
      scope: 'aws.cognito.signin.user.admin',
      auth_time: now,
      iss: 'https://cognito-idp.us-east-1.amazonaws.com/us-east-1_example',
      exp: now + 3600,
      iat: now,
      client_id: 'client123',
      username: 'testuser'
    });

    const result = explain(token);
    assert.equal(result.valid, true);
  });

  test('Service-to-service token', () => {
    const now = Math.floor(Date.now() / 1000);
    const token = createUnsigned({
      iss: 'service-a',
      sub: 'service-a',
      aud: 'service-b',
      iat: now,
      exp: now + 300, // Short-lived
      jti: 'unique-request-id-' + Date.now(),
      permissions: ['read:resource', 'write:resource']
    });

    const result = explain(token);
    assert.equal(result.valid, true);
    assert.ok(result.summary.includes('service-a'));
  });
});

// ============================================================================
// Algorithm handling
// ============================================================================

describe('Algorithm handling', () => {
  test('recognizes HS256', () => {
    const result = explain(TEST_TOKENS.basic);
    assert.equal(result.header.algorithm.value, 'HS256');
    assert.ok(result.header.algorithm.description.includes('HMAC'));
  });

  test('recognizes RS256 tokens', () => {
    const header = base64UrlEncode('{"alg":"RS256","typ":"JWT"}');
    const payload = base64UrlEncode('{"sub":"test"}');
    const token = `${header}.${payload}.signature`;

    const result = explain(token);
    assert.equal(result.header.algorithm.value, 'RS256');
    assert.equal(result.header.algorithm.type, 'asymmetric');
  });

  test('handles unknown algorithm', () => {
    const header = base64UrlEncode('{"alg":"UNKNOWN","typ":"JWT"}');
    const payload = base64UrlEncode('{"sub":"test"}');
    const token = `${header}.${payload}.signature`;

    const result = explain(token);
    assert.equal(result.header.algorithm.value, 'UNKNOWN');
    assert.ok(result.header.algorithm.description.includes('Unknown'));
  });
});
