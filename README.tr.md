# kanit

**AI ajanları için kanıt-öncelikli güvenlik bulguları. Çalışan kanıt yoksa, bulgu yok.**

Ajanlar zafiyet uydurur: kodu okur, "yetki kontrolü yok" der, olmayan bir kritik
bulgu yazar. İnsan bir saatini kurgu triyajına harcar.

`kanit` çıktının birimini değiştirir: ajan *iddia* edemez; tekrar oynatılabilir,
deterministik ve meşru bir kontrol isteğinden farklı bir istek/yanıt çifti
üretmek zorundadır. Beş kontrolün herhangi birinde kalan iddia
`unverified_claims` altında kalır ve **asla sayılmaz**.

## Neden var

Diğer "AI pentester" araçları *"ne yanlış olabilir?"* sorusunu yanıtlar.
kanit *"neyi kanıtladın?"* sorusunu yanıtlar — cevap "hiçbir şey" ise bunu söyler.

## Kurulum

```bash
pip install kanit-sec   # PyPI adı: kanit-sec -> komut: kanit
kanit demo --scan
```

`kanit` adı PyPI'da başka bir kanban aracına ait; bu yüzden dağıtım adı
`kanit-sec`, komut adı `kanit` kalıyor.

## Hızlı başlangıç

```bash
git clone https://github.com/grbqq/kanit
cd kanit

# tüm kanıtı çalıştır (zafiyetli + yamalı sürüm)
python3 -m kanit demo --scan --verbose

# kendi hedefinde, kendi iki hesabınla tara
python3 -m kanit run --target http://127.0.0.1:8765 --scenario idor \
    --attacker alice --victim bob --out kanit.json

# kararın tekrarlanabilir olduğunu kanıtla
python3 -m kanit verify --file kanit.json
```

Sıfır bağımlılık. Python 3.9+.

## "Doğrulandı" demek için beş şart

| # | Kontrol | Neyi eler |
|---|---|---|
| 1 | Saldırı iddia edildiği gibi başarılı | yanlış endpoint/durum |
| 2 | Aynı saldırı 2 kez → aynı durum **ve** gövde hash'i | kararsız/tek seferlik yanıt |
| 3 | Aynı istek **kimliksiz** → 401/403 | herkese açık endpoint (authz hatası değil) |
| 4 | Kurbanın kendi oturumu aynı veriyi döndürür | veri kurbanın değil |
| 5 | Saldırganın kendi kaydı kurban işaretini **içermez** | kendi verisini okuma, sızıntı değil |

Kalan her iddia, gerekçesiyle birlikte `unverified_claims` altına düşer. Skor
yalnızca doğrulanmış bulguları sayar.

## Rapor

`kanit.json` teslim edilebilir çıktıdır: makine-okunur, tekrar oynatılabilir
kanıt. Çerez/token'lar ham saklanmaz, yalnızca `sha256:` parmak izi tutulur.

## Ajanla kullanım

`SKILL.md`; Claude Code, Codex ve DeepSeek Harness için hazır skill'dir:
kanit'i çalıştır, yalnızca doğrulanmışları raporla, her reddi "bu bulguyu
yazmama gerekçesi" say.

## Sınırlar (dürüst)

- Bugün tek senaryo: JSON API'lerde **IDOR / nesne düzeyi yetki atlaması**.
- Hedefte kontrol ettiğin iki hesap gerekir (kanıtı mümkün kılan şey bu).
- Tarama yapmaz, iddiayı doğrular.
- Raporlar hedef yanıt örnekleri içerir; üretim sistemlerinin raporlarını commit'leme.

MIT lisanslı.
