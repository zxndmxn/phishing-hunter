"""Public brands to protect, and the domains they use themselves.

Based on the list in phishing-detector. The brands added here were chosen from the
targets named most often in PhishTank. A brand's own domain that is missing below can
raise a false alarm, unless the brand's own name servers answer for it.
"""

from typing import NamedTuple


class Brand(NamedTuple):
    name: str                      # as it appears in a host name
    domains: tuple                 # registrable domains the brand uses
    whole: bool = False            # an ordinary word or very short: match it only as a
                                   # whole word, or joined directly to a lure word


def _brand(name, domains, whole=False):
    return Brand(name, tuple(domains.split()), whole)


_GOOGLE = """
com ad ae com.af com.ag al am co.ao com.ar as at com.au az ba com.bd be bf bg com.bh
bi bj com.bn com.bo com.br bs bt co.bw by com.bz ca cd cf cg ch ci co.ck cl cm cn com.co
co.cr com.cu cv com.cy cz de dj dk dm com.do dz com.ec ee com.eg es com.et fi com.fj fm
fr ga ge gg com.gh com.gi gl gm gr com.gt gy com.hk hn hr ht hu co.id ie co.il im co.in
iq is it je com.jm jo co.jp co.ke com.kh ki kg co.kr com.kw kz la com.lb li lk co.ls lt
lu lv com.ly co.ma md me mg mk ml com.mm mn com.mt mu mv mw com.mx com.my co.mz com.na
com.ng com.ni ne nl no com.np nr nu co.nz com.om com.pa com.pe com.pg com.ph com.pk pl
pn com.pr ps pt com.py com.qa ro ru rw com.sa com.sb sc se com.sg sh si sk com.sl sn so
sm sr st com.sv td tg co.th com.tj tl tm tn to com.tr tt com.tw co.tz com.ua co.ug co.uk
com.uy co.uz com.vc co.ve co.vi com.vn vu ws rs co.za co.zm co.zw cat
""".split()

_AMAZON = """
com ca com.mx com.br ie es co.uk fr com.be nl de it se co.za pl eg com.tr sa ae in sg
com.au co.jp com.cn
""".split()

_PAYPAL = """
at be ca ch co co.in co.uk com com.au com.br com.hk com.mx com.sg de dk es fi fr ie in
it jp me net nl pl pt se
""".split()

_APPLE = """
at be ca ch co.in co.jp co.uk com com.au com.br com.cn com.mx com.sg de dk es fi fr ie
in it jp nl no pl pt se
""".split()

_FEDEX = """
ca co.in co.uk com com.au de fr it nl
""".split()

_YAHOO = """
ca co.in co.jp co.uk com com.au de es fr it nl
""".split()


def _on(name, ends, *others):
    return " ".join([f"{name}.{end}" for end in ends] + list(others))


BRANDS = (
    _brand("paypal", _on("paypal", _PAYPAL, "paypalobjects.com", "paypal-community.com")),
    _brand("apple", _on("apple", _APPLE, "icloud.com", "apple-cloudkit.com"), whole=True),
    _brand("icloud", "icloud.com apple.com", whole=True),
    _brand("google", _on("google", _GOOGLE, "google.org", "google-analytics.com", "youtube.com"), whole=True),
    _brand("gmail", "gmail.com google.com", whole=True),
    _brand("microsoft", "microsoft.com microsoftonline.com live.com office.com azure.com "
           # Defender for Cloud Apps puts these behind other sites' names.
           "mcas.ms admin-mcas.ms mcas-gov.ms admin-mcas-gov.ms mcas-df-gov.ms mcas-gov.us admin-mcas-gov.us"),
    _brand("office365", "office365.com office.com microsoft.com"),
    _brand("outlook", "outlook.com live.com office.com microsoft.com", whole=True),
    _brand("amazon", _on("amazon", _AMAZON, "amazon.science", "amazon-adsystem.com",
                        "amazonaws.com"), whole=True),
    _brand("netflix", "netflix.com"),
    _brand("facebook", "facebook.com facebook.net fb.com meta.com"),
    _brand("instagram", "instagram.com instagram-engineering.com"),
    _brand("whatsapp", "whatsapp.com whatsapp.net"),
    _brand("linkedin", "linkedin.com linkedin.cn"),
    _brand("dropbox", "dropbox.com"),
    _brand("docusign", "docusign.com docusign.net"),
    _brand("adobe", "adobe.com adobe.io"),
    _brand("chase", "chase.com", whole=True),
    _brand("wellsfargo", "wellsfargo.com"),
    _brand("bankofamerica", "bankofamerica.com"),
    _brand("citibank", "citibank.com citi.com"),
    _brand("coinbase", "coinbase.com"),
    _brand("binance", "binance.com binance.us"),
    _brand("steamcommunity", "steamcommunity.com steampowered.com"),
    _brand("github", "github.com github.io github.blog"),
    _brand("yahoo", _on("yahoo", _YAHOO), whole=True),
    _brand("fedex", _on("fedex", _FEDEX), whole=True),
    _brand("usps", "usps.com", whole=True),
    _brand("allegro", "allegro.pl allegro.cz allegro.sk allegro.hu allegro.eu allegro.com allegrolokalnie.pl"),
    _brand("inpost", "inpost.pl inpost.eu inpost.it inpost.es inpost.co.uk"),
    _brand("olx", "olx.pl olx.com olx.ua olx.ro olx.bg olx.pt olx.kz olx.uz olx.ba olx.com.br", whole=True),
    _brand("vinted", _on("vinted", "com fr pl de co.uk es it nl be lt cz pt se at lu sk hu ro fi dk hr gr ie".split()),
           whole=True),
    _brand("dhl", _on("dhl", "com de pl co.uk fr it nl es be at ch cz se".split()), whole=True),
    _brand("ebay", _on("ebay", "com co.uk de fr it es ca at ch ie nl pl be com.au".split(), "ebaystatic.com"),
           whole=True),
    _brand("hsbc", _on("hsbc", "com co.uk fr ca ae com.hk com.sg com.my com.au co.in com.mx".split()), whole=True),
    _brand("americanexpress", "americanexpress.com aexp.com aexp-static.com"),
    _brand("optus", "optus.com.au optusnet.com.au", whole=True),
    _brand("xfinity", "xfinity.com comcast.com comcast.net"),
    _brand("bradesco", "bradesco.com.br bradesco.com"),
)

# Extra domains whose name servers only answer for the brand itself.
NAME_SERVERS = {"microsoft": ("msft.net",), "outlook": ("msft.net",), "office365": ("msft.net",),
                "amazon": ("amzndns.com", "amzndns.net", "amzndns.org", "amzndns.co.uk")}
