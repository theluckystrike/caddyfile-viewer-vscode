'use strict';
module.exports = {
  prefix: 'zovoCaddy',
  triesKey: 'zovoCaddy.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditSecurity', title: 'Audit Caddyfile TLS and proxy security', command: 'zovoCaddy.auditSecurity' },
    { id: 'diffConfigs', title: 'Compare two Caddyfile configs', command: 'zovoCaddy.diffConfigs' },
    { id: 'exportRouteMap', title: 'Export route map and proxy inventory', command: 'zovoCaddy.exportRouteMap' },
  ],
};
