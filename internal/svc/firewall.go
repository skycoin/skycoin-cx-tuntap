package svc

// Firewall lets the UDP port of a hub through the firewall of the system
// (playbook, M2). The engine asks for it after a hub came up
// (engine.HubFirewall), and install makes the rule for the config that it
// finds there.
//
// On Windows it is one inbound rule in Windows Firewall, named as the
// service. Nothing is logged of a packet that passes, and nothing else is
// opened: one rule, one protocol, one port.
type Firewall struct{}
