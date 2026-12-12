"""List/detail/export/delete views."""

from django.urls import reverse

from netbox_ping.models import PingHistory, PingResult, SubnetScanResult

from .base import PingTestCase, make_history, make_ip, make_prefix, make_result

MODELS = ("pingresult", "pinghistory", "subnetscanresult")


def url(name, *args):
    return reverse(f"plugins:netbox_ping:{name}", args=args)


class ListViewTest(PingTestCase):
    def setUp(self):
        super().setUp()
        ips = [make_ip(f"192.0.2.{i}/24", dns_name=f"host{i}.example.com") for i in (1, 2)]
        self.objects = {
            "pingresult": [make_result(ip) for ip in ips],
            "pinghistory": [make_history(ip) for ip in ips],
            "subnetscanresult": [
                SubnetScanResult.objects.create(prefix=make_prefix(p), total_hosts=10, hosts_up=5)
                for p in ("192.0.2.0/24", "198.51.100.0/24")
            ],
        }
        self.classes = {
            "pingresult": PingResult,
            "pinghistory": PingHistory,
            "subnetscanresult": SubnetScanResult,
        }

    def test_list_detail_export_without_permission(self):
        for model in MODELS:
            with self.subTest(model=model):
                self.assertHttpStatus(self.client.get(url(f"{model}_list")), 403)
                self.assertHttpStatus(self.client.get(url(f"{model}_list") + "?export"), 403)
                self.assertHttpStatus(self.client.get(url(model, self.objects[model][0].pk)), 403)

    def test_list_detail_export_with_permission(self):
        self.grant("ipam.view_ipaddress", "ipam.view_prefix")
        for model in MODELS:
            with self.subTest(model=model):
                self.grant(f"netbox_ping.view_{model}")
                self.assertHttpStatus(self.client.get(url(f"{model}_list")), 200)
                response = self.client.get(url(f"{model}_list") + "?export")
                self.assertHttpStatus(response, 200)
                self.assertIn("text/csv", response["Content-Type"])
                self.assertHttpStatus(self.client.get(url(model, self.objects[model][0].pk)), 200)

    def test_list_search(self):
        self.grant("netbox_ping.view_pingresult", "netbox_ping.view_pinghistory", "netbox_ping.view_subnetscanresult")
        self.grant("ipam.view_ipaddress", "ipam.view_prefix")
        for model, query in (("pingresult", "192.0.2.1"), ("pinghistory", "host1"), ("subnetscanresult", "192.0.2.5")):
            with self.subTest(model=model):
                self.assertHttpStatus(self.client.get(url(f"{model}_list") + f"?q={query}"), 200)

    def test_bulk_delete_without_permission(self):
        for model in MODELS:
            with self.subTest(model=model):
                self.grant(f"netbox_ping.view_{model}")
                data = {"pk": [o.pk for o in self.objects[model]], "confirm": True, "_confirm": True}
                self.assertHttpStatus(self.client.post(url(f"{model}_bulk_delete"), data), 403)
                self.assertHttpStatus(
                    self.client.post(url(f"{model}_delete", self.objects[model][0].pk), {"confirm": True}), 403
                )
                self.assertEqual(self.classes[model].objects.count(), 2)

    def test_bulk_delete_with_permission(self):
        self.grant("ipam.view_ipaddress", "ipam.view_prefix")
        for model in MODELS:
            with self.subTest(model=model):
                self.grant(f"netbox_ping.view_{model}", f"netbox_ping.delete_{model}")
                data = {"pk": [o.pk for o in self.objects[model]], "confirm": True, "_confirm": True}
                self.assertHttpStatus(self.client.post(url(f"{model}_bulk_delete"), data), 302)
                self.assertEqual(self.classes[model].objects.count(), 0)

    def test_bulk_delete_constrained(self):
        self.grant("ipam.view_ipaddress", "ipam.view_prefix")
        for model in MODELS:
            with self.subTest(model=model):
                allowed, denied = self.objects[model]
                self.grant(f"netbox_ping.view_{model}")
                self.grant(f"netbox_ping.delete_{model}", constraints={"pk": allowed.pk})
                data = {"pk": [allowed.pk, denied.pk], "confirm": True, "_confirm": True}
                self.client.post(url(f"{model}_bulk_delete"), data)
                self.assertTrue(self.classes[model].objects.filter(pk=denied.pk).exists())
                self.assertHttpStatus(self.client.post(url(f"{model}_delete", denied.pk), {"confirm": True}), 404)
