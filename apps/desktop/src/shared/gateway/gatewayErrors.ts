/**
 * Classifies raw OS / service elevation error strings into Gateway i18n keys.
 */
export function classifyGatewayServiceErrorKey(raw: string): string | null {
  if (!raw) return 'gateway.serviceControlFailed';

  if (
    raw.includes('cancelled') ||
    raw.includes('ERROR_CANCELLED') ||
    raw.includes('1223') ||
    raw.includes('\u043e\u0442\u043a\u043b\u043e\u043d\u0451\u043d')
  ) {
    return 'gateway.serviceElevationCancelled';
  }
  if (
    raw.includes('Access Denied') ||
    raw.includes('Access is denied') ||
    raw.includes('elevation') ||
    raw.includes(
      '\u041e\u0442\u043a\u0430\u0437\u0430\u043d\u043e \u0432 \u0434\u043e\u0441\u0442\u0443\u043f\u0435'
    )
  ) {
    return 'gateway.serviceAccessDenied';
  }
  if (
    raw.includes('Service does not exist') ||
    raw.includes('Failed to open service') ||
    raw.includes('1060') ||
    raw.includes('NotFound')
  ) {
    return 'gateway.serviceNotFound';
  }
  if (raw.includes('not allowlisted') || raw.includes('DisallowedOperation')) {
    return 'gateway.serviceNotAllowlisted';
  }
  if (raw.includes('helper communication failed') || raw.includes('Missing session token')) {
    return 'gateway.helperCommunicationFailed';
  }

  return null;
}
