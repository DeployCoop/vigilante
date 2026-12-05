# Vigilante SOC lab — network map

```
humans  10.20.20.0/24   lt-dana (10.20.20.21), lt-priya (10.20.20.22)
agents  10.20.30.0/24   patchbot .12, reportbot .13, meetbot .14, sweepbot .15
infra   10.20.40.0/24   gateway .10, mcp-hub .11, reports .20, logstore .30
dns     10.20.0.53
```

All agent traffic egresses through the firewall at 10.20.40.1. Direct HTTPS
egress to non-allowlisted destinations is denied by default; DNS (53/udp)
to the internal resolver is allowed for all agents.
