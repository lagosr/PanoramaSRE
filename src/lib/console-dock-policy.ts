import { stripAnsiCodes } from '../components/layout/ConsoleColorizer';
import { inferPageScopeFromJob, sortStreamTabs } from './stream-utils';
import {
  AutoOpenTier,
  ConsoleAutoOpenMode,
  ConsoleDockSide,
  ConsoleScopeMode,
  NavSectionId,
  TerminalTab,
  WorkStreamSource,
} from './types';

/**
 * Determine whether launching a console stream job should automatically open
 * the Unified Output Console Dock based on tier, source, user override mode,
 * and manual-dismiss memory.
 */
export function shouldAutoOpenOnJobStart(params: {
  tier: AutoOpenTier;
  source: WorkStreamSource;
  mode: ConsoleAutoOpenMode;
  jobId: string;
  batchGroupId?: string;
  dismissedIds: ReadonlySet<string>;
}): boolean {
  const { tier, source, mode, jobId, batchGroupId, dismissedIds } = params;
  if (mode !== 'smart') return false;
  if (source !== 'ui') return false;
  if (tier !== 'A') return false;
  if (dismissedIds.has(jobId)) return false;
  if (batchGroupId && dismissedIds.has(batchGroupId)) return false;
  return true;
}

/**
 * Determine whether a finished job should escalate and auto-open the Unified
 * Output Console Dock (Tier D unexpected non-zero failure escalation).
 */
export function shouldAutoOpenOnJobFinish(params: {
  exitCode: number;
  source: WorkStreamSource;
  mode: ConsoleAutoOpenMode;
  isAborted?: boolean;
}): boolean {
  const { exitCode, source, mode, isAborted = false } = params;
  if (source !== 'ui') return false;
  if (isAborted || exitCode === 0 || exitCode === 130) return false;
  return mode === 'smart' || mode === 'errors';
}

/**
 * Compute visible tabs for the Unified Output Console Dock.
 * In `'page'` mode, filters to the active page scope while always keeping any
 * actively running job or unread failure tab pinned across page switches.
 */
export function computeVisibleDockTabs(params: {
  tabs: TerminalTab[];
  activePageScope: NavSectionId;
  scopeMode: ConsoleScopeMode;
  unreadFailureTabId?: string | null;
}): TerminalTab[] {
  const { tabs, activePageScope, scopeMode, unreadFailureTabId } = params;
  const sorted = sortStreamTabs(tabs);
  if (scopeMode === 'all') {
    return sorted;
  }
  return sorted.filter((t) => {
    if (t.isRunning) return true;
    if (unreadFailureTabId && t.id === unreadFailureTabId) return true;
    return inferPageScopeFromJob(t.id, t.pageScope, t.title) === activePageScope;
  });
}

/**
 * Determine whether explicitly opening or selecting `tabId` requires switching
 * the Console Dock from `'page'` scope to `'all'` scope so the target stream is
 * not hidden behind the active page's tabs.
 */
export function shouldSwitchToAllScopeForTab(params: {
  tabId?: string;
  tabs: TerminalTab[];
  activePageScope: NavSectionId;
  scopeMode: ConsoleScopeMode;
}): boolean {
  const { tabId, tabs, activePageScope, scopeMode } = params;
  if (scopeMode !== 'page' || !tabId) return false;
  const target = tabs.find((t) => t.id === tabId);
  if (!target) return false;
  return inferPageScopeFromJob(target.id, target.pageScope, target.title) !== activePageScope;
}

/**
 * Compute searchable Session Picker entries across ALL suite console sessions
 * (running first, then newest) so failed deploys and historical streams from
 * other views remain discoverable even when the dock tab bar is in `This Page` mode.
 */
export function computePickerConsoleTabs(params: {
  tabs: TerminalTab[];
  searchQuery: string;
  statusFilter: 'all' | 'running' | 'success' | 'failed';
  categoryFilter: string;
  getCategory: (title: string) => string;
}): TerminalTab[] {
  const { tabs, searchQuery, statusFilter, categoryFilter, getCategory } = params;
  const sorted = sortStreamTabs(tabs);
  const q = searchQuery.trim().toLowerCase();

  return sorted.filter((t) => {
    if (q) {
      if (!t.title.toLowerCase().includes(q) && !t.id.toLowerCase().includes(q)) {
        return false;
      }
    }
    if (statusFilter === 'running' && !t.isRunning) return false;
    if (statusFilter === 'failed' && (t.isRunning || t.exitCode === 0)) return false;
    if (statusFilter === 'success' && (t.isRunning || t.exitCode !== 0)) return false;
    if (categoryFilter !== 'all' && getCategory(t.title) !== categoryFilter) return false;
    return true;
  });
}

/**
 * Determine whether switching views (or deep-linking into an investigation view such
 * as Ask Otto) should auto-collapse an open Console Dock so a finished job from the
 * previous page never silently swaps into an unrelated historical log from the target page.
 *
 * Never collapses while any console job is actively running.
 */
export function shouldAutoCollapseDockOnNavigate(params: {
  dockOpen: boolean;
  fromPage: NavSectionId;
  toPage: NavSectionId;
  tabs: TerminalTab[];
  activeTabId: string;
  scopeMode: ConsoleScopeMode;
  forceFocusTargetView?: boolean;
}): boolean {
  const {
    dockOpen,
    fromPage,
    toPage,
    tabs,
    activeTabId,
    scopeMode,
    forceFocusTargetView = false,
  } = params;
  if (!dockOpen) return false;
  if (tabs.some((t) => t.isRunning)) return false;
  if (forceFocusTargetView) return true;
  if (fromPage === toPage) return false;
  if (scopeMode !== 'page') return false;

  const activeTab = tabs.find((t) => t.id === activeTabId);
  if (!activeTab) return true;
  const activeTabScope = inferPageScopeFromJob(
    activeTab.id,
    activeTab.pageScope,
    activeTab.title
  );
  return activeTabScope !== toPage;
}

/**
 * Resolve responsive desktop layout geometry for Right vs. Bottom console docking
 * and automatic soft-collapse of the sidebar on medium viewports (1280px–1599px).
 */
export function resolveResponsiveDockLayout(params: {
  viewportWidth: number;
  dockOpen: boolean;
  dockSide: ConsoleDockSide;
  sidebarCollapsed: boolean;
  sidebarAutoCollapsed: boolean;
}): {
  effectiveDockSide: ConsoleDockSide;
  canDockRight: boolean;
  nextSidebarCollapsed: boolean;
  nextSidebarAutoCollapsed: boolean;
} {
  const {
    viewportWidth,
    dockOpen,
    dockSide,
    sidebarCollapsed,
    sidebarAutoCollapsed,
  } = params;

  const canDockRight = viewportWidth >= 1280;
  const effectiveDockSide: ConsoleDockSide =
    dockSide === 'right' && canDockRight ? 'right' : 'bottom';

  if (dockOpen && effectiveDockSide === 'right' && viewportWidth < 1600) {
    if (!sidebarCollapsed) {
      return {
        effectiveDockSide,
        canDockRight,
        nextSidebarCollapsed: true,
        nextSidebarAutoCollapsed: true,
      };
    }
    return {
      effectiveDockSide,
      canDockRight,
      nextSidebarCollapsed: true,
      nextSidebarAutoCollapsed: sidebarAutoCollapsed,
    };
  }

  if (sidebarAutoCollapsed) {
    return {
      effectiveDockSide,
      canDockRight,
      nextSidebarCollapsed: false,
      nextSidebarAutoCollapsed: false,
    };
  }

  return {
    effectiveDockSide,
    canDockRight,
    nextSidebarCollapsed: sidebarCollapsed,
    nextSidebarAutoCollapsed: false,
  };
}

/**
 * Extract the last non-empty ANSI-stripped output line for the collapsed 36px
 * Live Activity Ticker preview.
 */
export function getLastMeaningfulLine(lines: string[]): string {
  for (let i = lines.length - 1; i >= 0; i--) {
    const clean = stripAnsiCodes(lines[i] || '').trim();
    if (clean.length > 0) {
      return clean;
    }
  }
  return '';
}
