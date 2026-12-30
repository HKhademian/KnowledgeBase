export const MAX_LEASE_TTL_MS = 180_000;

export const KB_STORAGE_METHODS = Object.freeze([
  'getRepoHead',
  'putRepoHead',
  'writeEntryShard',
  'readEntryShard',
  'pruneOldShards',
  'writeEdges',
  'readEdges',
  'syncUserSubs',
  'readPolicySnapshot',
  'writePolicySnapshot',
  'appendReceipt',
  'queryReceipts',
  'tryAcquireLease',
  'renewLease',
  'releaseLease',
  'reapExpiredLeases',
  'claimDueScheduleCas',
  'tryConsumeDailyQuota',
]);

export class StorageError extends Error {
  constructor(
    message,
    { code = 'KB_STORAGE_ERROR', statusCode = 500, details = undefined, cause = undefined } = {}
  ) {
    super(message, cause ? { cause } : undefined);
    this.name = 'StorageError';
    this.code = code;
    this.statusCode = statusCode;
    if (details !== undefined) {
      this.details = details;
    }
  }
}

export function isPlainObject(value) {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export function assertKbStorageImplementation(adapter) {
  if (adapter === null || typeof adapter !== 'object') {
    throw new StorageError('KbStorage adapter must be a non-null object', {
      code: 'KB_INVALID_STORAGE_ADAPTER',
      statusCode: 500,
    });
  }

  const caps = adapter.capabilities;
  if (
    !isPlainObject(caps) ||
    typeof caps.multiPod !== 'boolean' ||
    typeof caps.scheduler !== 'boolean'
  ) {
    throw new StorageError(
      'KbStorage adapter must expose boolean capabilities { multiPod, scheduler }',
      {
        code: 'KB_INVALID_STORAGE_CAPABILITIES',
        statusCode: 500,
      }
    );
  }

  const missingMethods = [];
  for (const methodName of KB_STORAGE_METHODS) {
    if (typeof adapter[methodName] !== 'function') {
      missingMethods.push(methodName);
    }
  }

  if (missingMethods.length > 0) {
    throw new StorageError(
      `KbStorage adapter is missing required contract methods: ${missingMethods.join(', ')}`,
      {
        code: 'KB_INCOMPLETE_STORAGE_ADAPTER',
        statusCode: 500,
        details: { missingMethods },
      }
    );
  }

  return adapter;
}

export function assertStorageCapabilities(
  adapter,
  required = { multiPod: false, scheduler: false }
) {
  assertKbStorageImplementation(adapter);

  if (!isPlainObject(required)) {
    throw new StorageError('Required storage capabilities descriptor must be a plain object', {
      code: 'KB_VALIDATION_ERROR',
      statusCode: 400,
    });
  }

  if (required.multiPod !== undefined && typeof required.multiPod !== 'boolean') {
    throw new StorageError('required.multiPod must be a boolean when provided', {
      code: 'KB_VALIDATION_ERROR',
      statusCode: 400,
    });
  }

  if (required.scheduler !== undefined && typeof required.scheduler !== 'boolean') {
    throw new StorageError('required.scheduler must be a boolean when provided', {
      code: 'KB_VALIDATION_ERROR',
      statusCode: 400,
    });
  }

  const missing = [];
  if (required.multiPod === true && adapter.capabilities.multiPod !== true) {
    missing.push('multiPod');
  }
  if (required.scheduler === true && adapter.capabilities.scheduler !== true) {
    missing.push('scheduler');
  }

  if (missing.length > 0) {
    throw new StorageError(
      `Storage adapter capabilities fail-closed check rejected missing requirement(s): ${missing.join(', ')}`,
      {
        code: 'KB_CAPABILITY_UNSUPPORTED',
        statusCode: 503,
        details: {
          missing,
          capabilities: {
            multiPod: adapter.capabilities.multiPod,
            scheduler: adapter.capabilities.scheduler,
          },
          required: {
            multiPod: Boolean(required.multiPod),
            scheduler: Boolean(required.scheduler),
          },
        },
      }
    );
  }

  return adapter;
}
