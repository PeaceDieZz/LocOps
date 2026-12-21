import { describe, it, expect } from 'vitest';
import type {
  Project,
  Route,
  RegisterRouteCommand,
  ChangeRecord,
  StorageInfo,
} from '../src/types/domain';

describe('Domain Contracts & Serialization', () => {
  it('correctly models a Project entity', () => {
    const project: Project = {
      id: '550e8400-e29b-41d4-a716-446655440000',
      name: 'LocOps Workbench',
      root_path: '/projects/locops',
      icon: 'folder',
      icon_color: 'emerald',
      created_at_epoch_s: 1700000000,
    };

    expect(project.id).toBe('550e8400-e29b-41d4-a716-446655440000');
    expect(project.name).toBe('LocOps Workbench');
    expect(project.root_path).toBe('/projects/locops');

    // Test JSON roundtrip fidelity
    const serialized = JSON.stringify(project);
    const parsed = JSON.parse(serialized) as Project;
    expect(parsed).toEqual(project);
  });

  it('correctly models a Route entity with TLS and Upstream target', () => {
    const route: Route = {
      id: '6ba7b810-9dad-11d1-80b4-00c04fd430c8',
      project_id: '550e8400-e29b-41d4-a716-446655440000',
      domain: 'api.localdev.me',
      target: {
        host: '127.0.0.1',
        port: 8080,
      },
      tls_mode: 'InternalCa',
      status: 'Active',
      created_at_epoch_s: 1700000000,
    };

    expect(route.domain).toBe('api.localdev.me');
    expect(route.target.port).toBe(8080);
    expect(route.tls_mode).toBe('InternalCa');
    expect(route.status).toBe('Active');

    const json = JSON.stringify(route);
    const roundtripped = JSON.parse(json) as Route;
    expect(roundtripped).toEqual(route);
  });

  it('correctly structures RegisterRouteCommand DTO', () => {
    const command: RegisterRouteCommand = {
      project_id: '550e8400-e29b-41d4-a716-446655440000',
      domain: 'frontend.test',
      target_host: 'localhost',
      target_port: 3000,
      tls_mode: 'InternalCa',
    };

    expect(command.target_port).toBe(3000);
    expect(command.domain).toBe('frontend.test');
  });

  it('correctly structures ChangeRecord for operational change audit', () => {
    const record: ChangeRecord = {
      operation: 'Create',
      route_id: '6ba7b810-9dad-11d1-80b4-00c04fd430c8',
      baseline_route: null,
      candidate_route: null,
      timestamp_epoch_s: 1700000000,
    };

    expect(record.operation).toBe('Create');
    expect(record.baseline_route).toBeNull();
  });

  it('correctly models StorageInfo IPC statistics', () => {
    const stats: StorageInfo = {
      db_path: 'C:\\Users\\User\\AppData\\Local\\locops\\data\\locops.db',
      schema_version: 1,
      projects_count: 3,
      routes_count: 5,
    };

    expect(stats.schema_version).toBe(1);
    expect(stats.projects_count).toBe(3);
    expect(stats.routes_count).toBe(5);

    const json = JSON.stringify(stats);
    const parsed = JSON.parse(json) as StorageInfo;
    expect(parsed).toEqual(stats);
  });
});
