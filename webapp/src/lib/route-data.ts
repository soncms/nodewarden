// Match the consumer routes in AppMainRoutes. Keep account-wide vault, profile
// and pending login approval queries separate: those are needed on every route.
export function auxiliaryRouteData(route: string, admin: boolean) {
  return {
    admin: admin && route === '/admin',
    account: route === '/settings/account',
    devices: route === '/settings/security/device-management' || route === '/security/devices',
    domains: route === '/settings/domain-rules',
  };
}
