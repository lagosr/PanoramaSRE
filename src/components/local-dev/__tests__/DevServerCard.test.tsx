import { describe, it, expect, vi } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { DevServerCard } from '../DevServerCard';
import type { DiscoveredApp, HostingTarget } from '../../../lib/types';

function makeApp(overrides: {
  slug?: string;
  appId?: string;
  hostingTarget?: HostingTarget;
  status?: 'STOPPED' | 'RUNNING_MANAGED' | 'RUNNING_EXTERNAL';
} = {}): DiscoveredApp {
  const slug = overrides.slug ?? 'auth';
  const appId = overrides.appId ?? slug;
  return {
    manifest: {
      schemaVersion: 1,
      appId,
      slug,
      hostingTarget: overrides.hostingTarget ?? 'wsh-docker',
      displayName: slug === 'res' ? 'PanoramaResources' : 'PanoramaAuth',
      portalTitle: 'PanoramaAuth',
      description: 'Test app',
      basePath: `/${slug}`,
      port: slug === 'res' ? 4000 : 3000,
      containerName: `panorama-${slug}`,
      composeProject: `panorama-${slug}`,
      remoteAppRoot: `/opt/panorama-${slug}`,
      dataVolume: `/var/data/panorama-${slug}`,
      localSqlitePath: `data/${slug}.sqlite`,
      themeColor: 'purple',
      icon: 'Shield',
      portalOrder: 1,
      roles: ['admin'],
      sre: {
        deployScript: './deploy-docker.ps1',
        dbScript: './db-manager.ps1',
        devCommand: 'npm run dev',
        healthEndpoint: `/${slug}/api/health`,
        testCommand: 'npm test',
        typecheckCommand: 'npx tsc --noEmit',
        requiresAuthInDev: false,
        automatedBackupDefault: true,
        exposeInRemotePortal: true,
      },
    },
    workspacePath: `C:\\projects\\${slug}`,
    provenanceState: 'IN_SYNC',
    devServer: {
      app_id: appId,
      status: overrides.status ?? 'RUNNING_MANAGED',
      pid: overrides.status === 'STOPPED' ? null : 12345,
      port: slug === 'res' ? 4000 : 3000,
      base_path: `/${slug}`,
      local_url: `http://localhost:${slug === 'res' ? 4000 : 3000}/${slug}`,
      sqlite_path: null,
      sqlite_size_bytes: null,
      sqlite_user_version: null,
    },
  };
}

function collectButtons(node: unknown, out: Array<Record<string, unknown>> = []): Array<Record<string, unknown>> {
  if (!node || typeof node !== 'object') return out;
  if (Array.isArray(node)) {
    for (const item of node) collectButtons(item, out);
    return out;
  }
  const el = node as { type?: unknown; props?: Record<string, unknown> };
  if (el.type === 'button' && el.props) {
    out.push(el.props);
  }
  if (el.props?.children) {
    collectButtons(el.props.children, out);
  }
  return out;
}

describe('DevServerCard Clean Cache & Restart Action', () => {
  it('renders Clean Restart button for running Next.js apps and passes cleanCache=true when clicked', () => {
    const onRestart = vi.fn();
    const app = makeApp({ slug: 'auth', status: 'RUNNING_MANAGED' });

    const html = renderToStaticMarkup(
      <DevServerCard
        app={app}
        onStart={vi.fn()}
        onStartAuthAndApp={vi.fn()}
        onStop={vi.fn()}
        onRestart={onRestart}
      />
    );
    expect(html).toContain('Clean Restart');
    expect(html).toContain('aria-label="Clean cache and restart"');
  });

  it('invokes onRestart with cleanCache=false on Restart and cleanCache=true on Clean Restart', async () => {
    vi.resetModules();
    vi.doMock('react', async () => {
      const actual = await vi.importActual<typeof import('react')>('react');
      return {
        ...actual,
        useState: <T,>(init: T) => [init, vi.fn()] as const,
      };
    });

    const { DevServerCard: MockedCard } = await import('../DevServerCard');
    const onRestart = vi.fn();
    const app = makeApp({ slug: 'spendy', status: 'RUNNING_EXTERNAL' });
    const tree = MockedCard({
      app,
      onStart: vi.fn(),
      onStartAuthAndApp: vi.fn(),
      onStop: vi.fn(),
      onRestart,
    });

    const buttons = collectButtons(tree);
    const cleanBtn = buttons.find((b) => b['aria-label'] === 'Clean cache and restart');
    const restartBtn = buttons.find((b) => b.children === 'Restart');

    expect(cleanBtn).toBeDefined();
    expect(restartBtn).toBeDefined();

    (restartBtn?.onClick as () => void)();
    expect(onRestart).toHaveBeenNthCalledWith(1, 'spendy', 'C:\\projects\\spendy', 'npm run dev', 3000, false);

    (cleanBtn?.onClick as () => void)();
    expect(onRestart).toHaveBeenNthCalledWith(2, 'spendy', 'C:\\projects\\spendy', 'npm run dev', 3000, true);

    vi.doUnmock('react');
  });

  it('omits Clean Restart button for PanoramaResources and Cloudflare Pages or stopped apps', () => {
    const resHtml = renderToStaticMarkup(
      <DevServerCard
        app={makeApp({ slug: 'res', status: 'RUNNING_MANAGED' })}
        onStart={vi.fn()}
        onStartAuthAndApp={vi.fn()}
        onStop={vi.fn()}
        onRestart={vi.fn()}
      />
    );
    expect(resHtml).not.toContain('Clean Restart');

    const cfHtml = renderToStaticMarkup(
      <DevServerCard
        app={makeApp({ slug: 'parakith', hostingTarget: 'cloudflare-pages', status: 'RUNNING_MANAGED' })}
        onStart={vi.fn()}
        onStartAuthAndApp={vi.fn()}
        onStop={vi.fn()}
        onRestart={vi.fn()}
      />
    );
    expect(cfHtml).not.toContain('Clean Restart');

    const stoppedHtml = renderToStaticMarkup(
      <DevServerCard
        app={makeApp({ slug: 'auth', status: 'STOPPED' })}
        onStart={vi.fn()}
        onStartAuthAndApp={vi.fn()}
        onStop={vi.fn()}
        onRestart={vi.fn()}
      />
    );
    expect(stoppedHtml).not.toContain('Clean Restart');
  });
});
