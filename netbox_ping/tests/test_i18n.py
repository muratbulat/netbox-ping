"""Turkish catalogue: pages render translated with ``tr`` and keep the English wording otherwise."""

from django.conf import settings
from django.urls import reverse
from django.utils import timezone, translation

from netbox_ping.models import INTERVAL_CHOICES, PingResult, SSHJumpHost, SubnetScanResult

from .base import PingTestCase, make_history, make_ip, make_prefix, make_result


def url(name, *args):
    return reverse(f"plugins:netbox_ping:{name}", args=args)


class TurkishTranslationTest(PingTestCase):
    def setUp(self):
        super().setUp()
        self.user.is_superuser = True
        self.user.save()
        self.ip = make_ip("192.0.2.1/24", dns_name="host1.example.com")
        self.prefix = make_prefix("192.0.2.0/24")
        self.result = make_result(self.ip)
        self.history = make_history(self.ip)
        self.scan = SubnetScanResult.objects.create(
            prefix=self.prefix, total_hosts=10, hosts_up=5, hosts_new=1, last_scanned=timezone.now()
        )
        self.jumphost = SSHJumpHost.objects.create(
            name="jump1",
            host="192.0.2.10",
            username="netbox",
            key_file="/nonexistent/key",
        )
        self.addCleanup(translation.deactivate)

    def get(self, path, language):
        # NetBox activates the user's language through LocaleMiddleware and the language cookie.
        self.client.cookies[settings.LANGUAGE_COOKIE_NAME] = language
        response = self.client.get(path)
        self.assertHttpStatus(response, 200)
        return response.content.decode()

    def pages(self):
        """(path, [(English, Turkish), ...]) covering every plugin template and template extension."""
        return (
            (
                url("pingresult_list"),
                [
                    ("Ping Results", "Ping Sonuçları"),
                    ("Quick filters", "Hızlı filtreler"),
                    ("Last Checked", "Son denetim"),
                ],
            ),
            (url("pingresult", self.result.pk), [("Ping Now", "Şimdi ping at")]),
            (url("pinghistory_list"), [("Checked At", "Denetim zamanı")]),
            (url("pinghistory", self.history.pk), [("Ping History Record", "Ping Geçmişi Kaydı")]),
            (url("subnetscanresult_list"), [("Total Hosts", "Toplam ana makine")]),
            (url("subnetscanresult", self.scan.pk), [("Scan Summary", "Tarama Özeti")]),
            (self.prefix.get_absolute_url(), [("Last Scan", "Son Tarama"), ("Discover IPs", "IP'leri keşfet")]),
            (reverse("ipam:prefix_list"), [("Ping Selected", "Seçilenlere ping at")]),
            (self.ip.get_absolute_url(), [("Ping Status", "Ping Durumu")]),
            (
                self.ip.get_absolute_url() + "ping/",
                [("Reset Uptime Statistics", "İstatistiklerini Sıfırla"), ("Ping History", "Ping Geçmişi")],
            ),
            (
                self.prefix.get_absolute_url() + "ping/",
                [("Auto-Scan Schedule", "Otomatik Tarama Zamanlaması"), ("Not scheduled", "Zamanlanmadı")],
            ),
            (
                url("settings"),
                [
                    ("Save Settings", "Ayarları kaydet"),
                    ("Primary DNS Server", "Birincil DNS sunucusu"),
                    ("SLA / Uptime Thresholds", "SLA / Çalışma Süresi Eşikleri"),
                ],
            ),
            (url("sshjumphost_list"), [("Add Jumphost", "Atlama sunucusu ekle")]),
            (url("sshjumphost_add"), [("Known hosts file", "Bilinen ana makineler dosyası")]),
            (url("sshjumphost_edit", self.jumphost.pk), [("Edit SSH Jumphost: jump1", "düzenle: jump1")]),
            (url("sshjumphost_delete", self.jumphost.pk), [("Confirm Delete", "Silmeyi onayla")]),
            (
                url("audit_report"),
                [("SLA / Uptime Summary", "SLA / Çalışma Süresi Özeti"), ("Export CSV", "CSV dışa aktar")],
            ),
            (url("audit_report") + "?report=coverage", [("Prefix Scan", "Önek taraması")]),
            (
                url("audit_report") + "?report=resets",
                [("No results for the selected filters.", "Seçilen filtrelere uygun sonuç yok.")],
            ),
            (url("audit_report") + "?export=pdf", [("Print preview.", "Baskı önizlemesi.")]),
        )

    def test_pages_in_turkish_and_english(self):
        for path, expected in self.pages():
            with self.subTest(path=path):
                turkish = self.get(path, "tr")
                english = self.get(path, "en")
                for source, target in expected:
                    self.assertIn(target, turkish)
                    self.assertIn(source, english)
                    self.assertNotIn(target, english)

    def test_status_badges_in_tables(self):
        for name in ("pingresult_list", "pinghistory_list"):
            with self.subTest(name=name):
                self.assertRegex(self.get(url(name), "tr"), r'text-bg-success">\s*Erişilebilir\s*<')
                self.assertRegex(self.get(url(name), "en"), r'text-bg-success">\s*Up\s*<')

    def test_csv_export_headers(self):
        path = url("audit_report") + "?export=csv"
        self.assertEqual(self.get(path, "tr").splitlines()[0].split(",")[:2], ["IP Adresi", "DNS Adı"])
        self.assertEqual(self.get(path, "en").splitlines()[0].split(",")[:2], ["IP Address", "DNS Name"])

    def test_discovery_limit_message(self):
        prefix = make_prefix("2001:db8::/64")
        for language, expected in (("tr", "keşfedilmeyecek"), ("en", "Refusing to discover 2001:db8::/64")):
            with self.subTest(language=language):
                self.client.cookies[settings.LANGUAGE_COOKIE_NAME] = language
                response = self.client.post(url("prefix_discover", prefix.pk), follow=True)
                self.assertIn(expected, " ".join(str(m) for m in response.context["messages"]))

    def test_lazy_labels(self):
        # Catalogue lookups that do not go through a page, including context-qualified entries.
        with translation.override("tr"):
            self.assertEqual(str(PingResult._meta.verbose_name_plural), "Ping Sonuçları")
            self.assertEqual(str(dict(INTERVAL_CHOICES)[0]), "Devre dışı")
            self.assertEqual(str(PingResult._meta.get_field("is_stale").verbose_name), "Eskimiş")
        with translation.override("en"):
            self.assertEqual(str(dict(INTERVAL_CHOICES)[0]), "Disabled")
            self.assertEqual(str(PingResult._meta.get_field("is_stale").verbose_name), "Stale")
