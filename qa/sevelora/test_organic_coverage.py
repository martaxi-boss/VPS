import unittest
from types import SimpleNamespace
import organic_coverage as audit


class PriceProof(unittest.TestCase):
    def setUp(self):
        self.items = [dict(id=str(n), categories=['casais'], subcategories=['jogos-casais'],
                           price=amount, inStock=True, currency='EUR')
                      for n, amount in enumerate([8, 10.01, 11, 24])]
        self.page = SimpleNamespace(links={audit.PRICE_LINK,'/pt/categoria/casais',
                                          '/pt/produto/1','/pt/produto/2','/pt/produto/3'},
                                    prices=[('0',800,1051)])

    def test_rounding_and_references(self):
        self.assertEqual(audit.stats(self.items), (4,1051))
        self.assertEqual(audit.check_item(self.items[0],self.items,self.page),3)
        self.items[-1]['subcategories']=['conjuntos-casais']
        self.page.prices=[('0',800,1001)]
        self.assertEqual(audit.check_item(self.items[0],self.items,self.page),3)

    def test_removed_item_and_changed_price(self):
        self.page.links.remove('/pt/produto/1')
        self.page.links.add('/pt/produto/8')
        with self.assertRaises(ValueError):
            audit.check_item(self.items[0],self.items,self.page)
        self.page.links.remove('/pt/produto/8')
        self.page.links.add('/pt/produto/1')
        self.items[0]['price']=8.01
        with self.assertRaises(ValueError):
            audit.check_item(self.items[0],self.items,self.page)

    def test_page_markup(self):
        path='/pt/produto/123'
        html='<link rel="canonical" href="'+audit.ROOT+path+'"><h1>Teste</h1>'
        note='<div data-price-item="123" data-price-cents="300" data-median-cents="321"></div>'
        page=audit.Page(path,html+note+'<script>'+note+'</script>')
        self.assertEqual(page.prices,[('123',300,321)])
        for body in [html+html,html.replace('123','125'),html+'<meta name="robots" content="noindex">']:
            with self.assertRaises(ValueError):
                audit.Page(path,body)

    def test_no_following_untrusted_paths_or_hidden_prices(self):
        for field,value in [('price',None),('price',2.123),('currency','USD'),('inStock',False)]:
            with self.assertRaises((ValueError,ArithmeticError)):
                audit.price({**self.items[0],field:value})
        with self.assertRaises(ValueError):
            audit.verify(dict(stale=False,products=[{**self.items[0],'id':'../checkout'}]),
                         lambda path:self.fail('Unexpected request'))
