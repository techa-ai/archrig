import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync, readFileSync, existsSync, mkdirSync } from 'fs';
import { join } from 'path';
import { tmpdir } from 'os';
import { createServer } from 'http';
import { generateKeyPairSync, sign, createPublicKey } from 'crypto';
import { PolicyStore } from '../src/registry/store.js';
import { createRegistryHandler } from '../src/registry/server.js';
import { pullPolicies, loadCachedPolicies } from '../src/registry/client.js';
import { loadConfig } from '../src/policy/loader.js';
import { mergeLayers } from '../src/policy/merger.js';
import { Principal } from '../src/runtime/contracts.js';
import { Layer } from '../src/types.js';
import * as yaml from 'js-yaml';

describe('Registry', () => {
  let testDir: string;
  let signingKey: any;
  let publicKeyPem: string;

  beforeEach(() => {
    testDir = mkdtempSync(join(tmpdir(), 'archrig-registry-'));
    const keypair = generateKeyPairSync('ed25519', {
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
      publicKeyEncoding: { type: 'spki', format: 'pem' }
    });
    signingKey = { key: keypair.privateKey, format: 'pem' as const };
    publicKeyPem = keypair.publicKey;
  });

  afterEach(() => {
    if (testDir) {
      rmSync(testDir, { recursive: true, force: true });
    }
  });

  describe('PolicyStore', () => {
    it('should publish and retrieve versioned policies', () => {
      const store = new PolicyStore(join(testDir, 'data'));
      const layer: Layer = { tools: { deny: ['delete_database'] } };

      const v1 = store.publish('acme', undefined, layer, signingKey as any, 'admin');
      expect(v1.version).toBe(1);
      expect(v1.org).toBe('acme');
      expect(v1.layer).toEqual(layer);

      const latest = store.latest('acme');
      expect(latest?.version).toBe(1);

      const v2 = store.publish('acme', undefined, { tools: { deny: ['drop_table'] } }, signingKey as any, 'admin');
      expect(v2.version).toBe(2);

      const versions = store.versions('acme');
      expect(versions).toHaveLength(2);
    });

    it('should verify signatures', () => {
      const store = new PolicyStore(join(testDir, 'data'));
      const layer: Layer = { tools: { deny: ['delete_database'] } };
      const policy = store.publish('acme', undefined, layer, signingKey as any, 'admin');

      const valid = PolicyStore.verify(policy, publicKeyPem);
      expect(valid).toBe(true);
    });

    it('should reject tampered policies', () => {
      const store = new PolicyStore(join(testDir, 'data'));
      const layer: Layer = { tools: { deny: ['delete_database'] } };
      const policy = store.publish('acme', undefined, layer, signingKey as any, 'admin');

      // Tamper with the layer
      const tampered = { ...policy, layer: { tools: { deny: ['harmless'] } } };
      const valid = PolicyStore.verify(tampered, publicKeyPem);
      expect(valid).toBe(false);
    });

    it('should handle team policies', () => {
      const store = new PolicyStore(join(testDir, 'data'));
      const layer: Layer = { paths: { forbidden: ['secrets/**'] } };
      const policy = store.publish('acme', 'engineering', layer, signingKey as any, 'admin');

      expect(policy.org).toBe('acme');
      expect(policy.team).toBe('engineering');
      expect(policy.version).toBe(1);

      const latest = store.latest('acme', 'engineering');
      expect(latest?.version).toBe(1);
    });
  });

  describe('Registry server', () => {
    it('should enforce admin role for publishing', async () => {
      const authenticate = async () => ({
        subject: 'viewer',
        roles: ['viewer' as const],
        via: 'local' as const
      });

      const handler = createRegistryHandler({
        dataDir: join(testDir, 'data'),
        authenticate,
        signingKey: signingKey as any
      });

      const { req, res } = mockRequest('POST', '/api/registry/acme', {
        layer: { tools: { deny: ['test'] } }
      });

      await handler(req, res);
      expect(res.statusCode).toBe(403);
    });

    it('should reject tools.allow in layers', async () => {
      const authenticate = async () => ({
        subject: 'admin',
        roles: ['admin' as const],
        via: 'local' as const
      });

      const handler = createRegistryHandler({
        dataDir: join(testDir, 'data'),
        authenticate,
        signingKey: signingKey as any
      });

      const { req, res } = mockRequest('POST', '/api/registry/acme', {
        layer: { tools: { allow: ['bash'] } }
      });

      await handler(req, res);
      expect(res.statusCode).toBe(400);
      expect(res._data).toContain('tools.allow is forbidden');
    });

    it('should serve public key without auth', async () => {
      const authenticate = async () => null;

      const handler = createRegistryHandler({
        dataDir: join(testDir, 'data'),
        authenticate,
        signingKey: signingKey as any
      });

      const { req, res } = mockRequest('GET', '/api/registry/public-key');
      await handler(req, res);

      expect(res.statusCode).toBe(200);
      const data = JSON.parse(res._data);
      expect(data.public_key).toBeTruthy();
    });

    it('should publish and retrieve policies', async () => {
      const authenticate = async () => ({
        subject: 'admin',
        roles: ['admin' as const, 'viewer' as const],
        via: 'local' as const
      });

      const handler = createRegistryHandler({
        dataDir: join(testDir, 'data'),
        authenticate,
        signingKey: signingKey as any
      });

      // Publish
      const { req: pubReq, res: pubRes } = mockRequest('POST', '/api/registry/acme', {
        layer: { tools: { deny: ['delete_database'] } }
      });
      await handler(pubReq, pubRes);
      expect(pubRes.statusCode).toBe(201);

      // Retrieve
      const { req: getReq, res: getRes } = mockRequest('GET', '/api/registry/acme/latest');
      await handler(getReq, getRes);
      expect(getRes.statusCode).toBe(200);
      const policy = JSON.parse(getRes._data);
      expect(policy.version).toBe(1);
      expect(policy.layer.tools.deny).toContain('delete_database');
    });
  });

  describe('Registry client', () => {
    it('should pull and cache policies', async () => {
      const root = join(testDir, 'repo');
      mkdirSync(root, { recursive: true });
      writeFileSync(join(root, '.archrig.yaml'), yaml.dump({
        org: { name: 'acme' },
        registry: {
          url: 'http://localhost:9999',
          org: 'acme',
          public_key: publicKeyPem
        }
      }));

      // Mock fetch
      const store = new PolicyStore(join(testDir, 'data'));
      const layer: Layer = { tools: { deny: ['delete_database'] } };
      const policy = store.publish('acme', undefined, layer, signingKey as any, 'admin');

      const mockFetch = async (url: string) => ({
        ok: true,
        json: async () => policy
      }) as any;

      const pulled = await pullPolicies(
        { org: { name: 'acme' }, registry: { url: 'http://localhost:9999', org: 'acme', public_key: publicKeyPem } },
        root,
        mockFetch
      );

      expect(pulled.org?.version).toBe(1);
      expect(pulled.org?.layer).toEqual(layer);

      // Check cache exists
      const cachePath = join(root, '.archrig', 'registry', 'acme.json');
      expect(existsSync(cachePath)).toBe(true);
    });

    it('should use cache when offline', async () => {
      const root = join(testDir, 'repo');
      const registryDir = join(root, '.archrig', 'registry');
      mkdirSync(registryDir, { recursive: true });

      const store = new PolicyStore(join(testDir, 'data'));
      const layer: Layer = { tools: { deny: ['delete_database'] } };
      const policy = store.publish('acme', undefined, layer, signingKey as any, 'admin');

      // Write cache
      writeFileSync(join(registryDir, 'acme.json'), JSON.stringify(policy));

      // Mock fetch that fails
      const mockFetch = async () => {
        throw new Error('network error');
      };

      const pulled = await pullPolicies(
        { org: { name: 'acme' }, registry: { url: 'http://localhost:9999', org: 'acme', public_key: publicKeyPem } },
        root,
        mockFetch as any
      );

      expect(pulled.fromCache).toBe(true);
      expect(pulled.org?.version).toBe(1);
    });

    it('should reject wrong public key', async () => {
      const root = join(testDir, 'repo');

      // Different key
      const wrongKeypair = generateKeyPairSync('ed25519', {
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
        publicKeyEncoding: { type: 'spki', format: 'pem' }
      });

      const store = new PolicyStore(join(testDir, 'data'));
      const layer: Layer = { tools: { deny: ['delete_database'] } };
      const policy = store.publish('acme', undefined, layer, signingKey as any, 'admin');

      const mockFetch = async () => ({
        ok: true,
        json: async () => policy
      }) as any;

      await expect(async () => {
        await pullPolicies(
          { org: { name: 'acme' }, registry: { url: 'http://localhost:9999', org: 'acme', public_key: wrongKeypair.publicKey } },
          root,
          mockFetch
        );
      }).rejects.toThrow('signature verification failed');
    });

    it('should reject tampered cache', async () => {
      const root = join(testDir, 'repo');
      const registryDir = join(root, '.archrig', 'registry');
      mkdirSync(registryDir, { recursive: true });

      const store = new PolicyStore(join(testDir, 'data'));
      const layer: Layer = { tools: { deny: ['delete_database'] } };
      const policy = store.publish('acme', undefined, layer, signingKey as any, 'admin');

      // Write cache
      writeFileSync(join(registryDir, 'acme.json'), JSON.stringify(policy));

      // Tamper with cache
      const tampered = { ...policy, layer: { tools: { deny: ['harmless'] } } };
      writeFileSync(join(registryDir, 'acme.json'), JSON.stringify(tampered));

      const cached = loadCachedPolicies(
        { org: { name: 'acme' }, registry: { url: 'http://localhost:9999', org: 'acme', public_key: publicKeyPem } },
        root
      );

      expect(cached).toBeNull();
    });
  });

  describe('Loader integration', () => {
    it('should add merge error when cache missing', () => {
      const root = join(testDir, 'repo');
      mkdirSync(root, { recursive: true });
      writeFileSync(join(root, '.archrig.yaml'), yaml.dump({
        org: { name: 'acme' },
        registry: {
          url: 'http://localhost:9999',
          org: 'acme',
          public_key: publicKeyPem
        }
      }));

      const config = loadConfig(join(root, '.archrig.yaml'), root);
      expect(config._mergeErrors).toContain('registry policy not pulled; run archrig registry pull');
    });

    it('should load registry layers from cache', () => {
      const root = join(testDir, 'repo');
      const registryDir = join(root, '.archrig', 'registry');
      mkdirSync(root, { recursive: true });
      mkdirSync(registryDir, { recursive: true });

      const store = new PolicyStore(join(testDir, 'data'));
      const orgLayer: Layer = { tools: { deny: ['delete_database'] } };
      const orgPolicy = store.publish('acme', undefined, orgLayer, signingKey as any, 'admin');

      const teamLayer: Layer = { paths: { forbidden: ['secrets/**'] } };
      const teamPolicy = store.publish('acme', 'engineering', teamLayer, signingKey as any, 'admin');

      // Write cache
      writeFileSync(join(registryDir, 'acme.json'), JSON.stringify(orgPolicy));
      writeFileSync(join(registryDir, 'acme-engineering.json'), JSON.stringify(teamPolicy));

      writeFileSync(join(root, '.archrig.yaml'), yaml.dump({
        org: { name: 'acme' },
        registry: {
          url: 'http://localhost:9999',
          org: 'acme',
          team: 'engineering',
          public_key: publicKeyPem
        }
      }));

      const config = loadConfig(join(root, '.archrig.yaml'), root);
      expect(config.layers?.org).toEqual(orgLayer);
      expect(config.layers?.department).toEqual(teamLayer);
      expect((config as any)._registry.org.version).toBe(1);
      expect((config as any)._registry.team.version).toBe(1);
    });
  });

  describe('Merger with registry', () => {
    it('should merge registry layers with local config', () => {
      const root = join(testDir, 'repo');
      const registryDir = join(root, '.archrig', 'registry');
      mkdirSync(root, { recursive: true });
      mkdirSync(registryDir, { recursive: true });

      const store = new PolicyStore(join(testDir, 'data'));
      const orgLayer: Layer = { tools: { deny: ['delete_database'] } };
      const orgPolicy = store.publish('acme', undefined, orgLayer, signingKey as any, 'admin');

      writeFileSync(join(registryDir, 'acme.json'), JSON.stringify(orgPolicy));

      writeFileSync(join(root, '.archrig.yaml'), yaml.dump({
        org: { name: 'acme' },
        registry: {
          url: 'http://localhost:9999',
          org: 'acme',
          public_key: publicKeyPem
        },
        tools: { deny: ['drop_table'] }
      }));

      const config = loadConfig(join(root, '.archrig.yaml'), root);
      const merged = mergeLayers(config);

      // Both denies should be present
      expect(merged.tools?.deny).toContain('delete_database');
      expect(merged.tools?.deny).toContain('drop_table');
    });

    it('should not allow local layer to remove registry deny', () => {
      const root = join(testDir, 'repo');
      const registryDir = join(root, '.archrig', 'registry');
      mkdirSync(root, { recursive: true });
      mkdirSync(registryDir, { recursive: true });

      const store = new PolicyStore(join(testDir, 'data'));
      const orgLayer: Layer = { tools: { deny: ['delete_database'] } };
      const orgPolicy = store.publish('acme', undefined, orgLayer, signingKey as any, 'admin');

      writeFileSync(join(registryDir, 'acme.json'), JSON.stringify(orgPolicy));

      writeFileSync(join(root, '.archrig.yaml'), yaml.dump({
        org: { name: 'acme' },
        registry: {
          url: 'http://localhost:9999',
          org: 'acme',
          public_key: publicKeyPem
        },
        tools: { deny: [] }
      }));

      const config = loadConfig(join(root, '.archrig.yaml'), root);
      const merged = mergeLayers(config);

      // Registry deny must still be present
      expect(merged.tools?.deny).toContain('delete_database');
    });
  });
});

// Mock HTTP request/response helpers
function mockRequest(method: string, path: string, body?: any) {
  const req = {
    method,
    url: path,
    headers: {},
    [Symbol.asyncIterator]: async function* () {
      if (body) {
        yield Buffer.from(JSON.stringify(body));
      }
    }
  } as any;

  const res = {
    statusCode: 200,
    _headers: {} as any,
    _data: '',
    writeHead(status: number, headers?: any) {
      this.statusCode = status;
      if (headers) this._headers = headers;
    },
    end(data?: string) {
      if (data) this._data = data;
    }
  } as any;

  return { req, res };
}

describe('registry handler prefix', () => {
  it('ignores paths outside /api/registry', async () => {
    const { createRegistryHandler } = await import('../src/registry/server.js');
    const { generateKeyPairSync } = await import('crypto');
    const { mkdtempSync } = await import('fs');
    const { tmpdir } = await import('os');
    const { join } = await import('path');
    const h = createRegistryHandler({ dataDir: mkdtempSync(join(tmpdir(), 'reg-')), authenticate: async () => null, signingKey: generateKeyPairSync('ed25519').privateKey });
    const handled = await h({ url: '/dashboard', method: 'GET', headers: {} } as any, {} as any);
    expect(handled).toBe(false);
  });
});
