# Summarizes the state of the Windows Filtering Platform that "netsh wfp show state" wrote.
# Usage: python3 -I wfplook.py <wfpstate.xml>
import re
import sys
from collections import Counter
import xml.etree.ElementTree as ET

text = open(sys.argv[1], encoding='utf-8').read()
text = re.sub(r'<\?xml[^>]*\?>', '', text)
root = ET.fromstring('<root>' + text + '</root>')
state = root.find('wfpstate')


def child(el, name):
    if el is None:
        return None
    e = el.find(name)
    return None if e is None else e.text


def named(el):
    d = el.find('displayData')
    return child(d, 'name') if d is not None else None


def value(v):
    """The value of a condition: the first typed child that has text."""
    for c in v:
        if c.text and c.tag not in ('type',):
            return ' '.join(c.text.split())[:70]
    return ''


providers = {child(i, 'providerKey'): named(i) for i in state.find('providers')}
sublayers = {child(i, 'subLayerKey'): named(i) for i in state.find('subLayers')}
print(len(providers), 'providers:', ', '.join(sorted(set(v or '?' for v in providers.values()))))
print(len(sublayers), 'sublayers:', ', '.join('%s=%s' % (child(i, 'weight'), named(i)) for i in state.find('subLayers')))

filters = []
layers = {}
for item in state.find('layers'):
    layer = item.find('layer')
    key = child(layer, 'layerKey')
    layers[key] = named(layer)
    for f in item.find('filters') or []:
        action = f.find('action')
        conds = ['%s %s %s' % (child(c, 'fieldKey'), child(c, 'matchType'), value(c.find('conditionValue')))
                 for c in f.find('filterCondition') or []]
        filters.append(dict(layer=key, sublayer=sublayers.get(child(f, 'subLayerKey'), child(f, 'subLayerKey')),
                            name=child(f.find('displayData'), 'name'), action=child(action, 'type'),
                            callout=child(action, 'calloutKey'), prov=providers.get(child(f, 'providerKey'), child(f, 'providerKey')),
                            weight=value(f.find('weight')), flags=' '.join(' '.join(x.text.split()) for x in f.find('flags') or []),
                            conds=conds))
print(len(layers), 'layers,', len(filters), 'filters')

WATCH = ('INBOUND_IPPACKET_V4', 'INBOUND_TRANSPORT_V4', 'ALE_AUTH_RECV_ACCEPT_V4', 'DATAGRAM_DATA_V4', 'STREAM_V4',
         'ALE_FLOW_ESTABLISHED_V4', 'ALE_CONNECT_REDIRECT_V4', 'ALE_CONNECT_V4', 'OUTBOUND_TRANSPORT_V4')
print('\n--- the filters by provider, in the layers on the way in')
for w in WATCH:
    c = Counter((f['sublayer'], f['action'], f['prov'], f['callout'] or '') for f in filters if f['layer'].endswith(w))
    if c:
        print(' ', w, ':', len([f for f in filters if f['layer'].endswith(w)]), 'filters')
        for k, v in sorted(c.items(), key=lambda kv: str(kv[0])):
            print('     %4d x sublayer=%s | %s | provider=%s | callout=%s' % ((v,) + k))

print('\n--- the filters that are not of the firewall, in the layers on the way in, with their conditions')
for f in filters:
    if not f['layer'].endswith(WATCH):
        continue
    if 'MPSSVC_WF' in str(f['sublayer']) or f['prov'] == 'FWPM_PROVIDER_MPSSVC_WF' or f['sublayer'] == 'WFP Built-in MPSSVC Windows Firewall Sublayer':
        continue
    print('  %s | sublayer %s | %s | %s %s | provider %s | weight %s | flags %s' % (
        f['layer'], f['sublayer'], f['name'], f['action'], 'callout=' + str(f['callout']) if f['callout'] else '', f['prov'], f['weight'], f['flags']))
    for c in f['conds'][:6]:
        print('        ', c)
