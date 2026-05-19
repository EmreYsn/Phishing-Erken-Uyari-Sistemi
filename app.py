import streamlit as st
import joblib
import re
from urllib.parse import urlparse, urlunparse
from scipy.sparse import hstack

st.set_page_config(
    page_title="Phishing Erken Uyarı Sistemi", 
    page_icon="🛡️", 
    layout="centered"
)

st.markdown("""
<meta name="description" content="Akademik araştırma projesi - URL tabanlı oltalama tespiti. YBS eğitim amaçlı siber güvenlik aracı.">
<meta name="robots" content="noindex, nofollow">
<meta name="googlebot" content="noindex, nofollow">
""", unsafe_allow_html=True)

st.markdown("""
<style>
    :root {
        --ana-renk: #0B2447; 
        --buton-hover: #19376D;
        --secim-rengi: #4CAF50; 
    }
    @media (prefers-color-scheme: dark) {
        :root {
            --ana-renk: #00CED1; 
            --buton-hover: #40E0D0;
            --secim-rengi: #4CAF50; 
        }
    }
    h1, h2, h3 { color: var(--ana-renk) !important; }
    div[data-baseweb="select"] > div:focus-within {
        border-color: var(--secim-rengi) !important;
        box-shadow: 0 0 0 1px var(--secim-rengi) !important;
    }
    .stButton>button {
        border: 2px solid var(--ana-renk) !important;
        color: var(--ana-renk) !important;
        font-weight: bold;
        border-radius: 8px;
        transition: all 0.3s ease-in-out;
    }
    .stButton>button:hover {
        background-color: var(--ana-renk) !important;
        color: white !important;
        border-color: var(--buton-hover) !important;
        box-shadow: 0px 4px 10px rgba(0, 0, 0, 0.3);
    }
    hr { border-bottom-color: var(--ana-renk) !important; opacity: 0.3; }
</style>
""", unsafe_allow_html=True)

def ozellik_hazirla(url):
    features = []
    features.append(len(url)) # 0: uzunluk
    features.append(url.count('@')) # 1: at_isareti
    features.append(url.count('-')) # 2: tire_sayisi
    
    ip_pattern = re.compile(r'(([01]?\d\d?|2[0-4]\d|25[0-5])\.){3}([01]?\d\d?|2[0-4]\d|25[0-5])')
    features.append(1 if ip_pattern.search(url) else 0) # 3: ip_var_mi
    
    features.append(url.count('.')) # 4: nokta_sayisi
    features.append(1 if url.startswith('https') else 0) # 5: https_var_mi
    features.append(sum(c.isdigit() for c in url)) # 6: rakam_sayisi
    
    tuzak_kelimeler = ['login', 'verify', 'update', 'secure', 'account', 'bank', 'confirm', 'free', 'bonus', 'admin']
    tuzak_sayisi = sum(url.lower().count(kelime) for kelime in tuzak_kelimeler)
    features.append(tuzak_sayisi) # 7: tuzak_kelime
    
    return [features]

def analiz_nedenlerini_bul(url):
    nedenler = []
    suspicious_words = ['login', 'verify', 'update', 'account', 'secure', 'bank', 'confirm', 'password']
    for word in suspicious_words:
        if word in url.lower():
            nedenler.append(f"🚩 Şüpheli anahtar kelime tespit edildi: **'{word}'**")
    if len(url) > 75:
        nedenler.append("🚩 URL uzunluğu alışılmadık derecede fazla (Kafa karıştırma taktiği).")
    if url.count('.') > 3:
        nedenler.append("🚩 Çok fazla alt alan adı (subdomain) kullanımı tespit edildi.")
    if "@" in url:
        nedenler.append("🚩 URL içinde '@' sembolü var (Kimlik gizleme tekniği olabilir).")
    if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url):
        nedenler.append("🚩 Doğrudan IP adresi üzerinden bağlantı sağlanıyor (Güvenilirlik düşük).")
    if url.lower().endswith('.io') or '.io/' in url.lower():
        nedenler.append("🚩 Üst seviye alan adı (.io), oltalama faaliyetlerinde istatistiksel olarak yüksek risk barındırmaktadır.")
    return nedenler

st.markdown("""
<div style="background: linear-gradient(135deg, #1a5276, #2e86c1); padding: 20px; border-radius: 10px; margin-bottom: 25px; border-left: 5px solid #f39c12;">
    <h4 style="color: #f39c12; margin: 0 0 10px 0;">⚠️ Akademik Araştırma Projesi</h4>
    <p style="color: #ecf0f1; margin: 0; font-size: 0.95rem;">
        Bu platform, <strong>Yönetim Bilişim Sistemleri</strong> eğitimi kapsamında geliştirilmiş bir 
        <strong>siber güvenlik araştırma aracıdır</strong>. Makine öğrenimi modelleri kullanarak URL tabanlı 
        oltalama (phishing) tespiti yapmaktadır. Herhangi bir kişisel veri toplamaz, 
        zararlı yazılım barındırmaz ve tamamen eğitim amaçlıdır.
    </p>
    <p style="color: #85c1e9; margin: 8px 0 0 0; font-size: 0.85rem;">
        👨‍🎓 Geliştirici: Yasin Emre Karabacak | 📧 yasinemre453@gmail.com
    </p>
</div>
""", unsafe_allow_html=True)

st.title("🛡️ Oltalama Erken Uyarı Sistemi")
st.markdown("### Siber Tehdit Laboratuvarına Hoş Geldiniz!")
st.write("Lütfen analiz etmek istediğiniz bağlantıyı aşağıya yapıştırın. Sistemimiz, arkadaki makine öğrenimi modellerini kullanarak saniyeler içinde güvenlik analizi yapacaktır.")

st.sidebar.markdown("## 🔍 Analist Paneli")
uzman_modu = st.sidebar.checkbox("🔬 Uzman Analiz Modunu Etkinleştir")
if uzman_modu:
    st.sidebar.info("Şu an 'Analist' profilindesiniz. Derin yapısal analiz ve arka plan istatistikleri sunulacaktır.")

st.markdown("---")
st.markdown("### 🧠 Zeka Seçimi")
secilen_motor = st.selectbox(
    "Taramayı yapacak yapay zeka modelini seçiniz:",
    ("🦸‍♂️ KARMA (Ortak Akıl - %96.24)", "🏎️ XGBoost (%94.29)", "🌳 Random Forest (%96.87)", 
     "🚀 LightGBM (%94.39)", "📐 SVM (%94.67)", "🌲 Karar Ağacı (%96.10)")
)

st.markdown("---")
beyaz_liste = ["youtube.com", "google.com", "facebook.com", "instagram.com", "twitter.com", "youthall.com", 
               "linkedin.com", "github.com", "microsoft.com", "apple.com", "netflix.com", "coderspace.io",
               "amazon.com", "trendyol.com", "hepsiburada.com", "e-devlet.gov.tr", "turkiye.gov.tr",
               "chatgpt.com", "openai.com", "claude.ai", "anthropic.com", "epicgames.com", "localhost", 
               "127.0.0.1","cisco.com", "netacad.com", "steampowered.com", "steamcommunity.com"]

st.markdown("### 🔍 İncelenecek URL'yi Girin:")
col_proto, col_url = st.columns([1, 4])
with col_proto:
    secilen_protokol = st.selectbox("Protokol", ["https://", "http://"], label_visibility="collapsed")
with col_url:
    saf_url_girisi = st.text_input("URL", placeholder="example.com/login", label_visibility="collapsed")

if st.button("🚀 Bağlantıyı Tara"):
    if saf_url_girisi:
        temizlenmis_saf_url = re.sub(r'^https?:\/\/', '', saf_url_girisi.strip())
        tam_url = secilen_protokol + temizlenmis_saf_url
        parsed_url = urlparse(tam_url)
        domain = parsed_url.netloc.replace('www.', '').split(':')[0]
        sade_url = urlunparse((parsed_url.scheme, domain, parsed_url.path, '', '', ''))

        guvenli_mi = False
        eslesen_kok_domain = ""
        for bl_domain in beyaz_liste:
            if domain == bl_domain or domain.endswith("." + bl_domain):
                guvenli_mi = True
                eslesen_kok_domain = bl_domain
                break

        if guvenli_mi:
             st.markdown("### 📊 Analiz Sonucu")
             st.success(f"✅ GÜVENLİ! Bağlantı '{eslesen_kok_domain}' adlı küresel Beyaz Liste (Whitelist) alan adına aittir.")
        else:
            with st.spinner('Sistem bağlantıyı hücresel düzeyde analiz ediyor... Lütfen bekleyin.'):
                try:
                    tfidf = joblib.load('tfidf_vektoru.pkl')
                    
                    if "KARMA" in secilen_motor: model = joblib.load('megazord_fit.pkl')
                    elif "XGBoost" in secilen_motor: model = joblib.load('xgb_fit.pkl')
                    elif "Random Forest" in secilen_motor: model = joblib.load('rf_fit.pkl')
                    elif "LightGBM" in secilen_motor: model = joblib.load('lgbm_fit.pkl')
                    elif "SVM" in secilen_motor: model = joblib.load('svm_fit.pkl')
                    elif "Karar Ağacı" in secilen_motor: model = joblib.load('dt_fit.pkl')
                    
                    X_metin = tfidf.transform([sade_url]) 
                    ham_ozellikler = ozellik_hazirla(sade_url)[0] 
                    X_sayisal = [ham_ozellikler] 
                    
                    X_hibrit = hstack([X_metin, X_sayisal])
                    tahmin = model.predict(X_hibrit)
                    
                    st.markdown("### 📊 Analiz Sonucu")
                    if tahmin[0] == 1:
                        st.error("🚨 KRİTİK TEHLİKE! Bu bağlantı bir OLTALAMA (Phishing) sitesi olarak tanımlandı. Kesinlikle veri girişi yapmayınız!")
                        detaylar = analiz_nedenlerini_bul(saf_url_girisi)
                        with st.expander("🔍 Detaylı Analiz Nedenleri (XAI)", expanded=True):
                            if detaylar:
                                for d in detaylar: st.write(d)
                            else:
                                st.write("🚩 Yapay zeka modeli, URL içindeki karmaşık karakter dizilimlerini (TF-IDF) geçmişteki saldırı örüntüleriyle yüksek oranda benzer bulmuştur.")
                            st.caption("Not: Bu bulgular makine öğrenimi modelinin kararını destekleyen yapısal anormalliklerdir.")
                    else:
                        st.success("✅ GÜVENLİ! Yapısal analiz sonucunda bu bağlantıda herhangi bir oltalama anormalliği tespit edilmedi.")
                        with st.expander("🛡️ Güvenlik Raporu (Neden Güvenli?)", expanded=True):
                            st.write("✅ Hedef URL, bilinen zararlı kelime örüntülerini (TF-IDF) barındırmamaktadır.")
                            st.write("✅ URL sözcüksel yapısı ve karakter dağılımı meşru kurumsal sitelerle (örn: .tr, global siteler) benzerlik göstermektedir.")

                    # ==========================================
                    # 🚀 UZMAN MODU: 8 ÖZELLİKLE KUSURSUZ UYUM!
                    # ==========================================
                    if uzman_modu:
                        st.markdown("---")
                        st.markdown("### 🔬 Analist İstihbarat Ekranı (Arka Plan Verileri)")
                        st.info(f"**Vektörel Temiz URL:** `{sade_url}`")
                        st.write("**Çıkarılan Yapısal Öznitelikler (Feature Engineering):**")
                        
                        col1, col2, col3, col4 = st.columns(4)
                        col1.metric(label="Uzunluk", value=ham_ozellikler[0])
                        col2.metric(label="@ İşareti", value=ham_ozellikler[1])
                        col3.metric(label="Tire (-)", value=ham_ozellikler[2])
                        col4.metric(label="IP Adresi", value="Var" if ham_ozellikler[3] == 1 else "Yok")
                        
                        col5, col6, col7, col8 = st.columns(4)
                        col5.metric(label="Nokta (.)", value=ham_ozellikler[4])
                        col6.metric(label="HTTPS", value="Var" if ham_ozellikler[5] == 1 else "Yok")
                        col7.metric(label="Rakam Sayısı", value=ham_ozellikler[6])
                        col8.metric(label="Tuzak Kelime", value=ham_ozellikler[7])
                        
                        st.caption("Yukarıdaki 8 matematiksel özellik, kelime analizörü (TF-IDF) ile SciPy kütüphanesi üzerinden birleştirilerek Hibrit Yapay Zeka modeline beslenmiştir.")

                except FileNotFoundError:
                    st.error("Sistem Hatası: Yapay zeka model dosyaları (.pkl) bulunamadı!")
                except Exception as e:
                    st.error(f"Beklenmeyen bir hata oluştu: {e}")
    else:
        st.warning("Lütfen tarama yapabilmek için geçerli bir bağlantı adresi girin!")