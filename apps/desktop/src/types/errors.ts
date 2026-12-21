/**
 * LocOps Normalized Error Contracts and Utilities.
 *
 * Synchronized with Rust core types in `crates/locops-core/src/domain/app_error.rs`.
 */

export type ErrorCategory =
  'domain' | 'validation' | 'storage' | 'platform' | 'gateway' | 'internal';

export type ErrorCode =
  | 'INVALID_DOMAIN_NAME'
  | 'INVALID_UPSTREAM_TARGET'
  | 'ROUTE_CONFLICT'
  | 'PROJECT_NOT_FOUND'
  | 'VALIDATION_FAILED'
  | 'ENTITY_NOT_FOUND'
  | 'INVALID_LOCALE_PACK'
  | 'DATABASE_ERROR'
  | 'MIGRATION_ERROR'
  | 'BACKUP_ERROR'
  | 'ROLLBACK_ERROR'
  | 'CONSTRAINT_VIOLATION'
  | 'PLATFORM_ERROR'
  | 'PERMISSION_DENIED'
  | 'IO_ERROR'
  | 'GATEWAY_ERROR'
  | 'INTERNAL_ERROR';

export interface AppError {
  code: ErrorCode;
  message: string;
  category: ErrorCategory;
  details?: Record<string, unknown>;
}

/**
 * Type-guard checking whether an unknown error matches the serialized `AppError` schema.
 */
export function isAppError(err: unknown): err is AppError {
  return (
    typeof err === 'object' &&
    err !== null &&
    'code' in err &&
    'message' in err &&
    'category' in err &&
    typeof (err as AppError).code === 'string' &&
    typeof (err as AppError).message === 'string' &&
    typeof (err as AppError).category === 'string'
  );
}
