package svc

// Firewall keeps the rule of tuntap right in Windows Firewall: the rule
// of the tunnel (R2-02). Windows Firewall lets nothing come in on the
// adapter that has no rule, as on any other network of the machine. The
// rule lets what arrives on that adapter come in. What arrives there has
// passed the filter, which stands before the adapter. The engine makes the
// rule after the adapter came up, and takes it away when the adapter goes:
// at "down", when the server stops, and at a start with the adapter down
// (S4-12). Uninstall takes it away.
//
// A program of before M-Fixing, part 6, made another rule, named as the
// service: the port of a hub, for the tunnel between machines. The tunnel
// is gone, and the rule is taken away where that program made it (install,
// and RemoveRule, which the engine asks for at every start), so that no
// port stays open with nothing listening behind it.
//
// On Windows the rule of the tunnel is one inbound rule, named as the
// service with " tunnel" after that name. Nothing is logged of a packet
// that passes, and nothing else is opened: the rule is for the adapter
// only. A rule with the name that another program made goes before ours is
// made, so there is one, and it is ours (S4-11).
type Firewall struct{}
