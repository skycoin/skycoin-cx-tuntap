package engine

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/skycoin/tuntap/internal/api"
	"github.com/skycoin/tuntap/internal/filter"
	"github.com/skycoin/tuntap/internal/state"
)

// AddRule gives a rule to one list, the allow list or the deny list
// (playbook, M3): to the filter while the adapter is up, and to
// config.json, so that it is there after a restart. From the next packet
// on, whatever list it comes in, the rule is applied.
//
// The error is api.Invalid for a rule that cannot be used, and api.Conflict
// for one that the list has already.
func (e *Engine) AddRule(ctx context.Context, list api.List, text string) error {
	if list != api.ListAllow && list != api.ListDeny {
		return api.Invalid("there is no list %q: it is %q or %q", list,
			api.ListAllow, api.ListDeny)
	}
	e.log.Printf("%s add: asked through the API", list)
	rule, err := filter.ParseRule(text)
	if err != nil {
		err = api.Invalid("%v", err)
		e.log.Printf("%s add: %v", list, err)
		return err
	}

	e.opMu.Lock()
	defer e.opMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	e.setBusy(true)
	defer e.setBusy(false)

	cfg, err := e.opts.Store.Load()
	if err != nil {
		return err
	}
	if slices.Contains(rulesOf(cfg.Filter, list), state.Rule(rule)) {
		err = api.Conflict("the %s list has the rule %s already", list, rule)
		e.log.Printf("%s add: %v", list, err)
		return err
	}
	lists := withRule(cfg.Filter, list, state.Rule(rule), true)
	if err := lists.Rules().Check(); err != nil {
		err = api.Invalid("%v", err)
		e.log.Printf("%s add: %v", list, err)
		return err
	}
	if err := e.changeFilter(ctx, cfg.Filter, lists); err != nil {
		e.log.Printf("%s add: %v", list, err)
		return err
	}
	e.log.Printf("%s add: the rule %s is given to the filter and saved", list,
		rule)
	return nil
}

// RemoveRule takes a rule from one list and from config.json. When the
// adapter is down, only config.json changes. The error is api.Invalid for a
// rule that cannot be used, and api.NotFound when the list has no such
// rule.
func (e *Engine) RemoveRule(ctx context.Context, list api.List, text string) error {
	if list != api.ListAllow && list != api.ListDeny {
		return api.Invalid("there is no list %q: it is %q or %q", list,
			api.ListAllow, api.ListDeny)
	}
	e.log.Printf("%s remove: asked through the API", list)
	rule, err := filter.ParseRule(text)
	if err != nil {
		err = api.Invalid("%v", err)
		e.log.Printf("%s remove: %v", list, err)
		return err
	}

	e.opMu.Lock()
	defer e.opMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	e.setBusy(true)
	defer e.setBusy(false)

	cfg, err := e.opts.Store.Load()
	if err != nil {
		return err
	}
	if !slices.Contains(rulesOf(cfg.Filter, list), state.Rule(rule)) {
		err = api.NotFound("the %s list has no rule %s", list, rule)
		e.log.Printf("%s remove: %v", list, err)
		return err
	}
	lists := withRule(cfg.Filter, list, state.Rule(rule), false)
	if err := e.changeFilter(ctx, cfg.Filter, lists); err != nil {
		e.log.Printf("%s remove: %v", list, err)
		return err
	}
	e.log.Printf("%s remove: the rule %s is taken from the filter and from "+
		"config.json", list, rule)
	return nil
}

// Rules is one list as "allow list" and "deny list" send it: the texts of
// its rules, in the order of the filter.
func (e *Engine) Rules(list api.List) []string {
	return ruleTexts(rulesOf(e.config().Filter, list))
}

// Conns is the connection table of the filter, the entry seen last first
// (playbook, M3). While the adapter is down there is no filter, and the
// table is empty.
func (e *Engine) Conns() []api.Conn {
	flt := e.filter()
	conns := []api.Conn{}
	if flt == nil {
		return conns
	}
	for _, c := range flt.Conns() {
		conn := api.Conn{
			Verdict:   c.Verdict.String(),
			Direction: c.Direction.String(),
			Protocol:  filter.ProtocolName(c.Proto),
			Src:       c.Src.String(),
			Dst:       c.Dst.String(),
			SrcPort:   c.SrcPort,
			DstPort:   c.DstPort,
			Fragment:  c.Fragment,
			ICMP:      c.ICMPText(),
			FirstSeen: c.FirstSeen.UTC().Format(time.RFC3339),
			LastSeen:  c.LastSeen.UTC().Format(time.RFC3339),
			Packets:   c.Packets,
			Bytes:     c.Bytes,
		}
		conns = append(conns, conn)
	}
	return conns
}

// changeFilter gives lists to the filter while the adapter is up, and saves
// them in config.json. old is what the file said: when the save fails, the
// filter gets those back, which are still the ones it should have. The
// caller has opMu.
func (e *Engine) changeFilter(ctx context.Context, old, lists state.Filter) error {
	_, flt, _, tr := e.parts()
	live := flt != nil && !stopped(tr)
	if live {
		if err := flt.SetRules(lists.Rules()); err != nil {
			return fmt.Errorf("giving the lists to the filter: %w", err)
		}
	}
	if err := e.opts.Store.SetFilter(lists); err != nil {
		err = fmt.Errorf("saving the lists: %w", err)
		if live {
			if rerr := flt.SetRules(old.Rules()); rerr != nil {
				err = errors.Join(err, fmt.Errorf("and the filter could not "+
					"get its old lists back: %w", rerr))
			}
		}
		return err
	}
	e.mu.Lock()
	e.cfg.Filter = lists
	e.mu.Unlock()
	return nil
}

// rulesOf is one list of the filter.
func rulesOf(f state.Filter, list api.List) []state.Rule {
	if list == api.ListDeny {
		return f.Deny
	}
	return f.Allow
}

// withRule is the filter f with the rule added to the list, or taken from
// it when add is false. The list comes back in the order of the filter, as
// config.json keeps it.
func withRule(f state.Filter, list api.List, rule state.Rule, add bool) state.Filter {
	target := &f.Allow
	if list == api.ListDeny {
		target = &f.Deny
	}
	rules := slices.Clone(*target)
	if add {
		rules = append(rules, rule)
	} else {
		rules = slices.DeleteFunc(rules, func(r state.Rule) bool { return r == rule })
	}
	slices.SortFunc(rules, func(a, b state.Rule) int {
		return filter.Compare(a.Prefix(), b.Prefix())
	})
	*target = rules
	return f
}

// filterStatus is what "status" says of the lists.
func filterStatus(f state.Filter) api.FilterStatus {
	return api.FilterStatus{Default: string(f.Default),
		Allow: ruleTexts(f.Allow), Deny: ruleTexts(f.Deny)}
}

// ruleTexts is a list as the API sends it: a list, also when there is no
// rule.
func ruleTexts(rules []state.Rule) []string {
	out := make([]string, 0, len(rules))
	for _, r := range rules {
		out = append(out, r.String())
	}
	return out
}
