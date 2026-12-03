import React, { createContext, useContext, useMemo } from 'react';
import {
  ThemeProvider as UiKitThemeProvider,
  useTheme as useUiKitTheme,
  type ThemeContextType as UiKitThemeContextType,
} from '@lagosr/panorama-ui-kit';

export type Theme = 'dark' | 'light' | 'system';
export type ResolvedTheme = 'dark' | 'light';

export interface ThemeContextType extends Omit<UiKitThemeContextType, 'theme' | 'setTheme'> {
  theme: Theme;
  resolvedTheme: ResolvedTheme;
  setTheme: (theme: Theme) => void;
  toggleTheme: () => void;
}

const ThemeContext = createContext<ThemeContextType | undefined>(undefined);

export const THEME_STORAGE_KEY = 'panoramasre_theme';
export const UI_PREFS_STORAGE_KEY = 'panoramasre_ui_prefs';
export const THEME_BROADCAST_CHANNEL = 'panorama_theme_sync';

export function getSystemTheme(): ResolvedTheme {
  if (typeof window === 'undefined') return 'dark';
  return window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
}

export function readStoredTheme(): Theme {
  if (typeof window === 'undefined') return 'dark';
  try {
    const val = localStorage.getItem(THEME_STORAGE_KEY);
    if (val === 'light' || val === 'dark' || val === 'system') {
      return val;
    }
  } catch {}
  return 'dark';
}

export function writeStoredTheme(theme: Theme): void {
  if (typeof window === 'undefined') return;
  try {
    localStorage.setItem(THEME_STORAGE_KEY, theme);
    localStorage.setItem('panorama_theme', theme);
  } catch {}
}

export function applyThemeToDom(theme: Theme): ResolvedTheme {
  if (typeof document === 'undefined') return 'dark';
  const root = document.documentElement;
  const resolved: ResolvedTheme = theme === 'system' ? getSystemTheme() : theme;
  root.setAttribute?.('data-brand', 'sre');

  if (resolved === 'dark') {
    root.classList.remove('light');
    root.classList.add('dark');
    root.style.colorScheme = 'dark';
  } else {
    root.classList.remove('dark');
    root.classList.add('light');
    root.style.colorScheme = 'light';
  }

  return resolved;
}

const ThemeBridge: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const uiKit = useUiKitTheme();

  const value = useMemo<ThemeContextType>(
    () => ({
      ...uiKit,
      theme: uiKit.mode,
      resolvedTheme: uiKit.resolvedMode,
      setTheme: (next: Theme) => {
        uiKit.setMode(next);
        try {
          localStorage.setItem(THEME_STORAGE_KEY, next);
        } catch {}
      },
    }),
    [uiKit]
  );

  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
};

export const ThemeProvider: React.FC<{ children: React.ReactNode; initialTheme?: Theme }> = ({
  children,
  initialTheme,
}) => {
  const resolvedInitialMode = initialTheme || readStoredTheme();

  return (
    <UiKitThemeProvider
      brand="sre"
      syncMode="local"
      storageKey={UI_PREFS_STORAGE_KEY}
      initialTheme={resolvedInitialMode === 'light' ? 'light' : 'dark'}
      initialPreferences={{ mode: resolvedInitialMode }}
    >
      <ThemeBridge>{children}</ThemeBridge>
    </UiKitThemeProvider>
  );
};

export function useTheme(): ThemeContextType {
  const context = useContext(ThemeContext);
  if (!context) {
    throw new Error('useTheme must be used within a ThemeProvider');
  }
  return context;
}
