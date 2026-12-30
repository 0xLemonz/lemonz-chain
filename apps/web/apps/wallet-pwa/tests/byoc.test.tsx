import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { validateByocNodeUrl } from '@lec/core';
import { ByocNodeSwitcher } from '../src/screens';

const noop = () => {};

function render(value: string, applied: 'https' | 'loopback' | null = null) {
  return renderToStaticMarkup(
    <ByocNodeSwitcher
      lang="en"
      value={value}
      onChange={noop}
      onApply={noop}
      validation={value.trim() ? validateByocNodeUrl(value) : null}
      appliedKind={applied}
    />,
  );
}

describe('Wallet BYOC node URL switcher (https:// + loopback only)', () => {
  it('accepts https:// and loopback http://, enabling apply', () => {
    const https = render('https://lec-node.example.workers.dev');
    expect(https).toContain('data-testid="byoc-switcher"');
    expect(https).toContain('data-testid="byoc-url-kind"');
    expect(https).toContain('data-kind="https"');
    expect(https).toContain('“BYOC” route');
    expect(https).not.toMatch(/<button[^>]*disabled=""[^>]*data-testid="byoc-apply"/);

    const loop = render('http://127.0.0.1:8787');
    expect(loop).toContain('data-kind="loopback"');
    expect(loop).toContain('Local node');
    expect(loop).not.toMatch(/<button[^>]*disabled=""[^>]*data-testid="byoc-apply"/);
  });

  it('rejects plain http:// to a remote host (clearnet leak) and disables apply', () => {
    const insecure = render('http://evil.example');
    expect(insecure).toContain('data-testid="byoc-url-error"');
    expect(insecure).toContain('data-reason="insecure"');
    expect(insecure).toContain('clearnet leak (E-0501)');
    expect(insecure).toMatch(/<button[^>]*disabled=""[^>]*data-testid="byoc-apply"/);
    const garbage = render('not a url');
    expect(garbage).toContain('data-reason="invalid"');
    expect(garbage).toMatch(/<button[^>]*disabled=""[^>]*data-testid="byoc-apply"/);
    const empty = render('');
    expect(empty).toMatch(/<button[^>]*disabled=""[^>]*data-testid="byoc-apply"/);
    expect(empty).not.toContain('data-testid="byoc-url-error"');
  });

  it('shows the applied route kind (local vs byoc)', () => {
    const applied = render('https://node.example', 'https');
    expect(applied).toContain('data-testid="byoc-applied"');
    expect(applied).toContain('route: byoc');
    const local = render('http://localhost:8787', 'loopback');
    expect(local).toContain('route: local');
    expect(applied).toContain('same-origin requests only');
  });
});
