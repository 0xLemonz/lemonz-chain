import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { validateByocNodeUrl } from '@lec/core';
import {
  BYOC_CHECKLIST,
  ByocChecklistSection,
  ByocNodePanel,
  HeroSection,
  MinerControlCard,
  PortalStatusCard,
} from '../src/screens';

const noop = () => {};

describe('BYOC deployment checklist (cardless free tier, BYOC-DEPLOY.md concepts)', () => {
  it('lists every step with the real concepts and commands', () => {
    const html = renderToStaticMarkup(<ByocChecklistSection lang="en" />);
    expect(html).toContain('data-testid="byoc-checklist"');
    for (const step of BYOC_CHECKLIST) expect(html).toContain(`data-testid="byoc-step-${step.id}"`);
    expect(html).toContain('PureCF');
    expect(html).toContain('Neon Free');
    expect(html).toContain('Supabase Free');
    expect(html).toContain('lec_storage_contract_check()');
    expect(html).toContain('EXPECTED_PVK_SHA256');
    expect(html).toContain('FAILOVER_URL');
    expect(html).toContain('wrangler deploy');
    expect(html).toContain('/health');
    expect(html).toContain('byoc-miner.mjs');
    expect(html).toContain('100,000 requests');
    expect(html).toContain('X-LEC-Load');
    expect(html).toContain('never Access-Control-Allow-Origin');
    expect(html).toContain('BYOC-DEPLOY.md');
    expect(html).not.toMatch(/href="http/);
  });
});

describe('BYOC target node panel (https + loopback check, /v1/status pin match)', () => {
  it('rejects http:// remote and enables verify for https', () => {
    const bad = renderToStaticMarkup(
      <ByocNodePanel
        lang="en"
        url="http://evil.example"
        onUrl={noop}
        onVerify={noop}
        validation={validateByocNodeUrl('http://evil.example')}
        result={null}
      />,
    );
    expect(bad).toContain('data-testid="byoc-node-panel"');
    expect(bad).toContain('E-0501');
    expect(bad).toMatch(/<button[^>]*disabled=""[^>]*data-testid="byoc-node-verify"/);

    const ok = renderToStaticMarkup(
      <ByocNodePanel
        lang="en"
        url="https://node.example"
        onUrl={noop}
        onVerify={noop}
        validation={validateByocNodeUrl('https://node.example')}
        result={{ ok: true, height: 12, genesisHash: 'ab'.repeat(32), pvkSha256: 'cd'.repeat(32), pinMatch: true }}
      />,
    );
    expect(ok).toContain('data-testid="byoc-node-kind"');
    expect(ok).not.toMatch(/<button[^>]*disabled=""[^>]*data-testid="byoc-node-verify"/);
    expect(ok).toContain('data-testid="byoc-verify-result"');
    expect(ok).toContain('Pins match');
  });

  it('flags pin mismatch, unreachable node codes and missing reference pin honestly', () => {
    const mismatch = renderToStaticMarkup(
      <ByocNodePanel
        lang="en"
        url="https://node.example"
        onUrl={noop}
        onVerify={noop}
        validation={validateByocNodeUrl('https://node.example')}
        result={{ ok: true, height: 1, genesisHash: 'ff'.repeat(32), pvkSha256: 'cd', pinMatch: false }}
      />,
    );
    expect(mismatch).toContain('Pin mismatch — do not trust');
    expect(mismatch).toContain('data-ok="true"');

    const err = renderToStaticMarkup(
      <ByocNodePanel
        lang="en"
        url="https://node.example"
        onUrl={noop}
        onVerify={noop}
        validation={validateByocNodeUrl('https://node.example')}
        result={{ ok: false, code: 'E-0404' }}
      />,
    );
    expect(err).toContain('data-ok="false"');
    expect(err).toContain('data-code="E-0404"');

    const unknown = renderToStaticMarkup(
      <ByocNodePanel
        lang="en"
        url="https://node.example"
        onUrl={noop}
        onVerify={noop}
        validation={validateByocNodeUrl('https://node.example')}
        result={{ ok: true, height: 1, genesisHash: 'ab', pvkSha256: 'cd', pinMatch: null }}
      />,
    );
    expect(unknown).toContain('No reference pin supplied');
  });
});

describe('BYOC miner control — default Off, zero browser secrets', () => {
  it('shows mode: off, a copyable CLI command, and never asks for DATABASE_URL/service_role', () => {
    const html = renderToStaticMarkup(<MinerControlCard lang="en" nodeUrl="https://node.example" />);
    expect(html).toContain('data-testid="miner-control-card"');
    expect(html).toContain('data-testid="miner-mode-off"');
    expect(html).toContain('mode: off');
    expect(html).toContain('data-testid="miner-cli"');
    expect(html).toContain('byoc-miner.mjs');
    expect(html).toContain('--node https://node.example');
    expect(html).toContain('is ever collected in the browser');
    // Non-https node URLs never reach the command line (placeholder instead).
    const unsafe = renderToStaticMarkup(<MinerControlCard lang="en" nodeUrl="http://insecure.example" />);
    expect(unsafe).toContain('--node https://&lt;your-node&gt;');
  });
});

describe('Portal status card + hero with ZK Eclipse lockup', () => {
  it('hero renders the locked lockup and keeps the consensus highlights', () => {
    const html = renderToStaticMarkup(<HeroSection lang="en" onOpenDex={noop} />);
    expect(html).toContain('data-testid="zk-eclipse-lockup"');
    expect(html).toContain('Lemonz Chain (LEC)');
    expect(html).toContain('60s');
    expect(html).toContain('64/43');
    expect(html).toContain('16 KB');
    expect(html).toContain('160,000 lem');
    expect(html).toContain('data-testid="open-wallet"');
    expect(html).toContain('data-testid="open-dex"');
  });

  it('shows X-LEC-* diagnostics, LoadBadge and the archive-halted banner when /v1/status reports it', () => {
    const html = renderToStaticMarkup(
      <PortalStatusCard
        lang="en"
        trustState="local"
        tip={null}
        status="error"
        errorCode="E-0404"
        onRetry={noop}
        diagnostics={{ level: 'warn', quota: { read: 12, write: 0, req: 70, reset: 1 }, nodeId: 'abcd1234', failoverUrl: 'https://node2.example' }}
        cloudStatus={{ ok: true, storage_backend: 'neon', peers: 2, circuit_version: 3, sync: { halted: true, halt_reason: 'ARCHIVE_CONFLICT' } }}
      />,
    );
    expect(html).toContain('data-testid="status-card"');
    expect(html).toContain('data-testid="portal-load-badge"');
    expect(html).toContain('data-load="warn"');
    expect(html).toContain('X-LEC-Load: warn');
    expect(html).toContain('read 12%');
    expect(html).toContain('node abcd1234');
    expect(html).toContain('https://node2.example');
    expect(html).toContain('data-testid="portal-archive-halted"');
    expect(html).toContain('ARCHIVE_CONFLICT — Pruning Halted');
    expect(html).toContain('data-testid="portal-cloud-status"');
    expect(html).toContain('neon');
  });
});
