import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { render } from 'svelte/server';
import { createRawSnippet } from 'svelte';
import {
  DensityStore,
  densityStore,
  Button,
  Badge,
  Card,
  Input,
  StatusIndicator,
  Modal,
  EmptyState,
  CopyButton,
  Tooltip,
  Switch,
  Tabs,
  SearchInput,
  DropdownMenu,
  Skeleton,
  Select,
  Checkbox,
  RadioGroup,
  Collapsible,
  Textarea,
  cn,
} from '../src/shared/ui';
import type {
  DensityMode,
  ButtonVariant,
  ButtonSize,
  BadgeVariant,
  StatusType,
  CardVariant,
} from '../src/types/tokens';

describe('UI Primitives & Tokens (LOC-0015)', () => {
  describe('DensityStore', () => {
    let mockStorage: Record<string, string>;
    let mockDocumentElement: { dataset: Record<string, string> };

    beforeEach(() => {
      mockStorage = {};
      mockDocumentElement = { dataset: {} };

      // Stub global window, localStorage, and document if running in Node
      vi.stubGlobal('localStorage', {
        getItem: (key: string) => mockStorage[key] ?? null,
        setItem: (key: string, value: string) => {
          mockStorage[key] = value;
        },
        removeItem: (key: string) => {
          delete mockStorage[key];
        },
        clear: () => {
          mockStorage = {};
        },
      });

      vi.stubGlobal('document', {
        documentElement: mockDocumentElement,
      });

      vi.stubGlobal('window', {});
    });

    afterEach(() => {
      vi.unstubAllGlobals();
    });

    it('initializes with comfortable mode by default when storage is empty', () => {
      const store = new DensityStore();
      expect(store.mode).toBe('comfortable');
      expect(mockDocumentElement.dataset.density).toBe('comfortable');
    });

    it('loads saved density preference from localStorage on init', () => {
      mockStorage['locops_density_preference'] = 'compact';
      const store = new DensityStore();
      expect(store.mode).toBe('compact');
      expect(mockDocumentElement.dataset.density).toBe('compact');
    });

    it('ignores invalid saved values and keeps default', () => {
      mockStorage['locops_density_preference'] = 'invalid-density';
      const store = new DensityStore();
      expect(store.mode).toBe('comfortable');
    });

    it('updates density mode, persists to localStorage and syncs to DOM dataset', () => {
      const store = new DensityStore();
      expect(store.mode).toBe('comfortable');

      store.setDensity('compact');
      expect(store.mode).toBe('compact');
      expect(mockStorage['locops_density_preference']).toBe('compact');
      expect(mockDocumentElement.dataset.density).toBe('compact');

      store.setDensity('comfortable');
      expect(store.mode).toBe('comfortable');
      expect(mockStorage['locops_density_preference']).toBe('comfortable');
      expect(mockDocumentElement.dataset.density).toBe('comfortable');
    });

    it('toggles density between comfortable and compact', () => {
      const store = new DensityStore();
      expect(store.mode).toBe('comfortable');

      store.toggle();
      expect(store.mode).toBe('compact');

      store.toggle();
      expect(store.mode).toBe('comfortable');
    });

    it('does not write or trigger if setDensity is called with the current mode', () => {
      const store = new DensityStore();
      const setItemSpy = vi.spyOn(localStorage, 'setItem');

      store.setDensity('comfortable');
      expect(setItemSpy).not.toHaveBeenCalled();
    });

    it('handles missing window/document gracefully', () => {
      vi.unstubAllGlobals();
      const store = new DensityStore();
      expect(store.mode).toBe('comfortable');
      // Should not throw
      expect(() => store.setDensity('compact')).not.toThrow();
      expect(() => store.toggle()).not.toThrow();
      expect(() => store.applyToDOM()).not.toThrow();
    });

    it('exports a singleton densityStore instance', () => {
      expect(densityStore).toBeInstanceOf(DensityStore);
    });
  });

  describe('UI Primitives exports & contracts', () => {
    it('exports all standard UI primitives and density store from barrel', () => {
      expect(Button).toBeDefined();
      expect(Badge).toBeDefined();
      expect(Card).toBeDefined();
      expect(Input).toBeDefined();
      expect(StatusIndicator).toBeDefined();
      expect(Modal).toBeDefined();
      expect(EmptyState).toBeDefined();
      expect(CopyButton).toBeDefined();
      expect(Tooltip).toBeDefined();
      expect(Switch).toBeDefined();
      expect(Tabs).toBeDefined();
      expect(SearchInput).toBeDefined();
      expect(DropdownMenu).toBeDefined();
      expect(Skeleton).toBeDefined();
      expect(Select).toBeDefined();
      expect(Checkbox).toBeDefined();
      expect(RadioGroup).toBeDefined();
      expect(Collapsible).toBeDefined();
      expect(Textarea).toBeDefined();
      expect(cn).toBeDefined();
      expect(densityStore).toBeDefined();
      expect(DensityStore).toBeDefined();
    });

    it('merges conditional and conflicting Tailwind classes cleanly via cn()', () => {
      expect(cn('px-2 py-1 bg-surface text-secondary-fg', 'px-4 bg-elevated')).toBe(
        'py-1 text-secondary-fg px-4 bg-elevated'
      );
      expect(cn('text-sm', { hidden: false, 'font-medium': true }, undefined)).toBe(
        'text-sm font-medium'
      );
    });

    it('validates Button variants and sizes contract', () => {
      const variants: ButtonVariant[] = ['primary', 'secondary', 'outline', 'ghost', 'danger'];
      const sizes: ButtonSize[] = ['sm', 'md', 'lg'];
      expect(variants).toHaveLength(5);
      expect(sizes).toHaveLength(3);
    });

    it('validates Badge variants contract', () => {
      const badgeVariants: BadgeVariant[] = ['neutral', 'info', 'success', 'warning', 'danger'];
      expect(badgeVariants).toHaveLength(5);
    });

    it('validates Card variants contract', () => {
      const cardVariants: CardVariant[] = ['default', 'elevated', 'interactive'];
      expect(cardVariants).toHaveLength(3);
    });

    it('validates StatusIndicator status types', () => {
      const statuses: StatusType[] = [
        'active',
        'inactive',
        'warning',
        'blocked',
        'unknown',
        'error',
        'pending',
      ];
      expect(statuses).toHaveLength(7);
    });

    it('validates DensityMode union contract', () => {
      const modes: DensityMode[] = ['comfortable', 'compact'];
      expect(modes).toHaveLength(2);
    });

    it('replaces leading SVG icon and omits icon-button children while loading', () => {
      const iconAndLabel = createRawSnippet(() => ({
        render: () => '<svg data-testid="btn-icon"></svg><span>Save</span>',
      }));
      const textBtn = render(Button, {
        props: { loading: true, children: iconAndLabel },
      });
      expect(textBtn.body).toContain('aria-busy="true"');
      expect(textBtn.body).toContain('svg:first-of-type]:hidden');
      expect(textBtn.body).toContain('animate-spin');
      expect(textBtn.body).toContain('<span>Save</span>');

      const iconBtn = render(Button, {
        props: { size: 'icon', loading: true, ariaLabel: 'Toggle', children: iconAndLabel },
      });
      expect(iconBtn.body).toContain('animate-spin');
      expect(iconBtn.body).not.toContain('data-testid="btn-icon"');
      expect(iconBtn.body).not.toContain('<span>Save</span>');
    });

    it('keeps ColorPickerPopover content layered above Modal and ProjectsView watermark scaling smooth', () => {
      const popoverSrc = readFileSync(
        resolve(import.meta.dirname, '../src/shared/ui/ColorPickerPopover.svelte'),
        'utf-8'
      );
      expect(popoverSrc).toContain('z-[1200]');
      expect(popoverSrc).not.toContain('z-[60]');

      const projectCardSrc = readFileSync(
        resolve(import.meta.dirname, '../src/shared/projects/ProjectCard.svelte'),
        'utf-8'
      );
      expect(projectCardSrc).toContain('transition-[scale,opacity,right,bottom]');
      expect(projectCardSrc).toContain('transition-[scale,opacity]');
    });
  });
});
