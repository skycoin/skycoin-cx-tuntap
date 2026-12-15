package engine

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/api"
	"github.com/skycoin/skycoin-cx-tuntap/internal/filter"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// AddRule gives a rule to one list, the allow list or the deny list
// (playbook, M3): to the filter while the adapter is up, and to
// config.json, so that it is there after a restart. From the next packet
// on, the rule is applied.
//
// The filter and the file do not always say the same: an administrator
// may have edited config.json by hand, and that applies at the next "up"
// (docs/BUILD.md). So the rule goes to each as it is. The filter keeps the
// default and the lists it was made with, plus the rule: a change through
// the CLI does not apply a hand edit (S3-01).
//
// The error is api.Invalid for a rule that cannot be used, and api.Conflict
// for one that the list has already.
func (e *Engine) AddRule(ctx context.Context, list api.List, text string) error {
	return e.changeRule(ctx, list, text, true)
}

// RemoveRule takes a rule from one list and from config.json, as AddRule
// gives one (see there). While the adapter is up, the filter loses the rule
// from the lists it has; while it is down, only config.json changes. The
// error is api.Invalid for a rule that cannot be used, and api.NotFound when
// the list has no such rule.
func (e *Engine) RemoveRule(ctx context.Context, list api.List, text string) error {
	return e.changeRule(ctx, list, text, false)
}

// changeRule adds a rule to one list, or takes it away when add is false.
// The caller has nothing yet: opMu is taken here.
func (e *Engine) changeRule(ctx context.Context, list api.List, text string,
	add bool) error {
	if list != api.ListAllow && list != api.ListDeny {
		return api.Invalid("there is no list %q: it is %q or %q", list,
			api.ListAllow, api.ListDeny)
	}
	verb, said := "add", "added"
	if !add {
		verb, said = "remove", "removed"
	}
	e.log.Printf("%s %s: asked %s", list, verb, asker(ctx))
	rule, err := filter.ParseRule(text)
	if err != nil {
		err = api.Invalid("%v", err)
		e.log.Printf("%s %s: %v", list, verb, err)
		return err
	}

	e.opMu.Lock()
	defer e.opMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	e.setBusy(true)
	defer e.setBusy(false)

	inFile, err := e.opts.Store.Load()
	if err != nil {
		return err
	}
	// While the adapter is up, the filter has the lists it was made with,
	// and those are what "allow list" says and what decides that a rule is
	// there. While it is down there is no filter, and the file decides.
	_, flt, cfg, stack := e.parts()
	live := flt != nil && !stopped(stack)
	applied := cfg.Filter
	decides := inFile.Filter
	if live {
		decides = applied
	}
	r := state.Rule(rule)
	if add == slices.Contains(rulesOf(decides, list), r) {
		if add {
			err = api.Conflict("the %s list has the rule %s already", list, rule)
		} else {
			err = api.NotFound("the %s list has no rule %s", list, rule)
		}
		e.log.Printf("%s %s: %v", list, verb, err)
		return err
	}

	// The file gets the rule if it has not got it, and loses it if it has:
	// as it is, with whatever an administrator edited by hand. The filter
	// gets it on the lists it has, or nothing while the adapter is down.
	toFile := inFile.Filter
	if slices.Contains(rulesOf(inFile.Filter, list), r) != add {
		toFile = withRule(inFile.Filter, list, r, add)
	}
	if err := toFile.Rules().Check(); err != nil {
		err = api.Invalid("%v", err)
		e.log.Printf("%s %s: %v", list, verb, err)
		return err
	}
	toFilter := toFile
	if live {
		toFilter = withRule(applied, list, r, add)
		if err := toFilter.Rules().Check(); err != nil {
			err = api.Invalid("%v", err)
			e.log.Printf("%s %s: %v", list, verb, err)
			return err
		}
	}
	if err := e.setLists(flt, live, applied, toFilter, inFile.Filter, toFile); err != nil {
		e.log.Printf("%s %s: %v", list, verb, err)
		return err
	}
	if live {
		e.log.Printf("%s %s: the rule %s is %s in the filter and in config.json",
			list, verb, rule, said)
		// The open connections are asked of the lists again (M-Fixing,
		// section 4.1): what the deny list names now is closed, and what
		// the allow list had accepted, and that no rule names any more,
		// is closed too.
		e.reask()
	} else {
		e.log.Printf("%s %s: the rule %s is %s in config.json; the adapter is "+
			"down, and the filter gets it at the next \"up\"", list, verb, rule, said)
	}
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
			// By is who decided (M-Fixing, section 4.6): the allow list,
			// the deny list, the default, or the name of the instance.
			// To is where a forwarded, processed or open-port connection
			// went (part 4).
			By:        c.By,
			To:        c.To,
			FirstSeen: c.FirstSeen.UTC().Format(time.RFC3339),
			LastSeen:  c.LastSeen.UTC().Format(time.RFC3339),
			Packets:   c.Packets,
			Bytes:     c.Bytes,
		}
		conns = append(conns, conn)
	}
	return conns
}

// setLists gives toFilter to the filter while the adapter is up, and saves
// toFile in config.json when it differs from the file. The filter and the
// file are told apart: the file may hold a hand edit that "up" did not
// apply yet, which goes to the filter at the next "up" and not from here
// (S3-01).
//
// When the save fails, the filter gets applied back, which are the lists it
// had, and never those of the file: a change that is not saved is not
// applied either. flt and live say whether there is a filter, as changeRule
// found under opMu. The caller has opMu.
func (e *Engine) setLists(flt *filter.Device, live bool, applied, toFilter,
	file, toFile state.Filter) error {
	if live {
		if err := flt.SetRules(toFilter.Rules()); err != nil {
			return fmt.Errorf("giving the lists to the filter: %w", err)
		}
	}
	if sameFilter(file, toFile) {
		// The file has the rule already, or has it not: nothing to save.
	} else if err := e.opts.Store.SetFilter(toFile); err != nil {
		err = fmt.Errorf("saving the lists: %w", err)
		if live {
			if rerr := flt.SetRules(applied.Rules()); rerr != nil {
				err = errors.Join(err, fmt.Errorf("and the filter could not "+
					"get its old lists back: %w", rerr))
			}
		}
		return err
	}
	e.mu.Lock()
	e.cfg.Filter = toFilter
	e.mu.Unlock()
	return nil
}

// sameFilter says whether two filters say the same.
func sameFilter(a, b state.Filter) bool {
	return a.Default == b.Default && slices.Equal(a.Allow, b.Allow) &&
		slices.Equal(a.Deny, b.Deny)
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
		return filter.Compare(filter.Rule(a), filter.Rule(b))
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
