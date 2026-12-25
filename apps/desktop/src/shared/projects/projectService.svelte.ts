import { invoke } from '@tauri-apps/api/core';
import type { Project } from '../../types/domain';

class ProjectService {
  async listProjects(): Promise<Project[]> {
    return invoke<Project[]>('storage_list_projects');
  }

  async createProject(payload: {
    name: string;
    rootPath: string | null;
    icon?: string;
    iconColor?: string;
  }): Promise<Project> {
    return invoke<Project>('storage_create_project', payload);
  }

  async updateProject(payload: {
    id: string;
    name: string;
    rootPath: string | null;
    icon: string;
    iconColor: string;
  }): Promise<void> {
    await invoke('storage_update_project', payload);
  }

  async deleteProject(id: string): Promise<void> {
    await invoke('storage_delete_project', { id });
  }

  async reorderProjects(orderedIds: string[]): Promise<Project[]> {
    return invoke<Project[]>('storage_reorder_projects', { orderedIds });
  }

  async pickProjectFolder(initialPath: string | null = null): Promise<string | null> {
    return invoke<string | null>('storage_pick_project_folder', { initialPath });
  }
}

export const projectService = new ProjectService();
