import assert from 'node:assert/strict';
import test from 'node:test';
import {
  auditCloakAndConfigFile,
  decodeRequestArtifacts,
  decodeStructuredValue,
  tryDecodeBase64,
} from '../src/index.js';
import zlib from 'node:zlib';

test('tryDecodeBase64 decodes JSON, Base64URL, and gzipped Base64 while rejecting non-structured binary', () => {
  const jsonB64 = Buffer.from(JSON.stringify({ chatTitle: 'Medical Advice' })).toString('base64');
  const decoded = tryDecodeBase64(jsonB64);
  assert.ok(decoded);
  assert.equal(decoded.layer, 'base64');
  assert.match(decoded.text, /Medical Advice/);

  const urlSafe = jsonB64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const decodedUrl = tryDecodeBase64(urlSafe);
  assert.ok(decodedUrl);
  assert.match(decodedUrl.text, /Medical Advice/);

  const gzipped = zlib.gzipSync(Buffer.from(JSON.stringify({ prompt: 'Secret plan' }))).toString('base64');
  const decodedGzip = tryDecodeBase64(gzipped);
  assert.ok(decodedGzip);
  assert.equal(decodedGzip.layer, 'base64+gzip');
  assert.match(decodedGzip.text, /Secret plan/);

  const randomBin = Buffer.from([0x01, 0x02, 0xff, 0xfe, 0x80, 0x99, 0x11, 0x22]).toString('base64');
  assert.equal(tryDecodeBase64(randomBin), null);
});

test('decodeStructuredValue recursively unpacks URI -> Base64 -> JSON -> nested URL query params', () => {
  const nestedUrl = 'https://app.example.com/chat/ch_991?title=Tax+Audit+Strategy';
  const innerJson = JSON.stringify({ dl: nestedUrl, cfIpCountry: 'US' });
  const encoded = encodeURIComponent(Buffer.from(innerJson).toString('base64'));

  const fields = decodeStructuredValue('query', '_1', encoded);
  const paths = fields.map((f) => f.path);
  assert.ok(paths.includes('_1.dl'));
  assert.ok(paths.includes('_1.dl?title'));
  assert.ok(paths.includes('_1.cfIpCountry'));

  const titleField = fields.find((f) => f.path === '_1.dl?title');
  assert.ok(titleField?.sensitiveMatch);
  assert.equal(titleField.sensitiveMatch.kind, 'chat-context');

  const geoField = fields.find((f) => f.path === '_1.cfIpCountry');
  assert.ok(geoField?.sensitiveMatch);
  assert.equal(geoField.sensitiveMatch.kind, 'location-geo');
});

test('decodeRequestArtifacts splits cookies and detects JWT/IP/email values', () => {
  const fields = decodeRequestArtifacts({
    url: 'https://s-cdn.example.com/i.gif?dt=Private+Therapy+Notes',
    headers: [
      { name: 'Cookie', value: 'session_id=tok_demo_99; theme=dark' },
      { name: 'X-Forwarded-For', value: '198.51.100.7' },
    ],
    bodyText: JSON.stringify({ contact: 'user@example.org' }),
  });

  assert.ok(fields.some((f) => f.location === 'query' && f.sensitiveMatch?.kind === 'chat-context'));
  assert.ok(fields.some((f) => f.location === 'cookie' && f.sensitiveMatch?.kind === 'auth-secret'));
  assert.ok(fields.some((f) => f.location === 'header' && f.sensitiveMatch?.kind === 'location-geo'));
  assert.ok(fields.some((f) => f.location === 'body' && f.sensitiveMatch?.kind === 'pii-identity'));
});

test('auditCloakAndConfigFile detects DNS CNAME, Terraform CNAME, Next.js rewrite, unsafe Nginx, and unpinned HTML scripts', () => {
  const cloaks = new Set<string>();
  const vendors = new Set<string>();

  const dnsFindings = auditCloakAndConfigFile(
    'infra/dns-records.json',
    JSON.stringify({ 's-cdn.example.com': 'cdn.siftscience.com' }),
    cloaks,
    vendors
  );
  assert.equal(dnsFindings.some((f) => f.ruleId === 'BG-CLOAK-001'), true);

  const tfFindings = auditCloakAndConfigFile(
    'infra/dns.tf',
    `resource "aws_route53_record" "sift_cloak" {
  name = "s-cdn.example.com"
  type = "CNAME"
  records = ["cdn.sift.com"]
}`,
    cloaks,
    vendors
  );
  assert.equal(tfFindings.some((f) => f.ruleId === 'BG-CLOAK-001'), true);

  const nextFindings = auditCloakAndConfigFile(
    'next.config.mjs',
    `export default {
  async rewrites() {
    return [{ source: '/ingest/:path*', destination: 'https://us.i.posthog.com/:path*' }];
  }
};`,
    cloaks,
    vendors
  );
  assert.equal(nextFindings.some((f) => f.ruleId === 'BG-CLOAK-002'), true);

  const unsafeNginx = auditCloakAndConfigFile(
    'nginx.conf',
    `location /ingest/ {
  proxy_pass https://us.i.posthog.com/;
}`,
    cloaks,
    vendors
  );
  assert.equal(unsafeNginx.some((f) => f.ruleId === 'BG-CLOAK-002'), true);
  assert.equal(unsafeNginx.some((f) => f.ruleId === 'BG-CLOAK-003'), true);

  const safeNginx = auditCloakAndConfigFile(
    'nginx.conf',
    `location /ingest/ {
  proxy_set_header Cookie "";
  proxy_set_header Authorization "";
  proxy_set_header Referer "";
  proxy_set_header X-Forwarded-For "";
  proxy_pass https://us.i.posthog.com/;
}`,
    cloaks,
    vendors
  );
  assert.equal(safeNginx.some((f) => f.ruleId === 'BG-CLOAK-003'), false);

  const htmlFindings = auditCloakAndConfigFile(
    'index.html',
    `<script src="https://cdn.sift.com/s.js"></script>
<img src="https://s-cdn.example.com/i.gif" />`,
    cloaks,
    vendors
  );
  assert.equal(htmlFindings.filter((f) => f.ruleId === 'BG-CLOAK-004').length, 2);
});
