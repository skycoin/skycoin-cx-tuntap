package svc

// Firewall keeps the rules of tuntap right in Windows Firewall. One is the
// rule of a hub (playbook, M2): the port of a hub is open, as UDP, or as
// TCP when its transport is the one on SSH, and a
// machine that is not a hub has no such rule. The engine asks for it at
// every start (for a machine that is not a hub) and after the adapter came
// up (engine.HubFirewall); install makes the rule for the config that it
// finds there.
//
// The other is the rule of the tunnel (R2-02): Windows Firewall lets
// nothing come in on the adapter of the tunnel that has no rule, as on any
// other network of the machine. The rule lets what arrives on that adapter
// come in. What arrives there has passed WireGuard and the filter, which
// stands before the adapter. The engine makes the rule after the adapter
// came up, and takes it away when the adapter goes: at "down", when the
// server stops, and at a start with the tunnel down (S4-12). Uninstall
// takes both away.
//
// On Windows each is one inbound rule, named as the service, and the rule
// of the tunnel with " tunnel" after that name. Nothing is logged of a
// packet that passes, and nothing else is opened: the rule of a hub is one
// protocol and one port, and the rule of the tunnel is for the adapter of
// the tunnel only. A rule with the name that another program made goes
// before ours is made, so there is one, and it is ours (S4-11).
type Firewall struct{}
