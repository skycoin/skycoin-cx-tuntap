package svc

// Firewall keeps the firewall rule of a hub (playbook, M2): the UDP port
// of a hub is open, and a machine that is not a hub has no such rule. The
// engine asks for it at every start (for a machine that is not a hub) and
// after the adapter came up (engine.HubFirewall); install makes the rule
// for the config that it finds there.
//
// On Windows it is one inbound rule in Windows Firewall, named as the
// service. Nothing is logged of a packet that passes, and nothing else is
// opened: one rule, one protocol, one port.
type Firewall struct{}
