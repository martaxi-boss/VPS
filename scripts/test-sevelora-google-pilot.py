#!/usr/bin/env python3
"""Offline behavior checks for the candidate-only Google worker."""
import copy
import importlib.util
from pathlib import Path

module_path = Path(__file__).with_name('sevelora-google-pilot.py')
spec = importlib.util.spec_from_file_location('sevelora_google_pilot', module_path)
pilot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pilot)

catalog = {'version': 1, 'merchantId': 'vivelavita', 'feedId': 'pt-top2000',
           'products': [{'id': str(900000 + i), 'brand': 'Marca',
                         'name': f'Produto {i}', 'description': f'Descrição completa {i} com 10 cm.',
                         'price': 9.99} for i in range(300)]}
cache, jobs, reused = pilot.make_plan(catalog, {})
assert len(jobs) == 2400 and reused == 0
assert sum(len(batch) for batch in pilot.batches(jobs)) == 2400
assert all(len(batch) <= 12 and sum(pilot.units(j['text']) for j in batch) <= 20000
           for batch in pilot.batches(jobs))
for batch in pilot.batches(jobs):
    n = pilot.apply_result(cache, batch, {'results': [
        {'id': j['id'], 'text': 'Tradução de teste ' + j['text']} for j in batch]})
    assert n == len(batch)
assert cache['production_authorized'] is False
assert all(v['status'] != 'approved' for e in cache['entries'].values()
           for t in e['translations'].values() for v in t.values())
_, jobs, reused = pilot.make_plan(catalog, cache)
assert not jobs and reused == 2400
changed = copy.deepcopy(catalog)
changed['products'][0]['price'] = 10.99
_, jobs, reused = pilot.make_plan(changed, cache)
assert not jobs and reused == 2400
changed['products'][0]['name'] += ' atualizado'
_, jobs, reused = pilot.make_plan(changed, cache)
assert len(jobs) == 4 and reused == 2396
changed['products'].pop(1)
next_cache, jobs, reused = pilot.make_plan(changed, cache)
assert len(next_cache['entries']) == 299 and len(jobs) == 4 and reused == 2388
print('PASS 300 products, 2400 candidate fields, no-change, price-only, title change, removal, no publication')
