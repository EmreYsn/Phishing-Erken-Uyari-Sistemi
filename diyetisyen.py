import joblib
import os

def diyet_yaptir(orijinal_dosya, yeni_dosya):
    print(f"⏳ {orijinal_dosya} dosyası okunuyor. (Biraz uzun sürebilir, devasa dosya!)...")
    # Obez modeli yüklüyoruz
    obez_model = joblib.load(orijinal_dosya)
    
    print(f"🏋️ {orijinal_dosya} için sıkıştırma (diyet) işlemi başladı...")
    # 'compress=3' en iyi dengeyi sağlar. (1 hızlıdır, 9 en sıkıdır ama yavaşlatır)
    joblib.dump(obez_model, yeni_dosya, compress=3)
    
    eski_boyut = os.path.getsize(orijinal_dosya) / (1024 * 1024)
    yeni_boyut = os.path.getsize(yeni_dosya) / (1024 * 1024)
    print(f"✅ Başarılı! | Eski Boyut: {eski_boyut:.1f} MB -> Yeni Boyut: {yeni_boyut:.1f} MB\n")

print("☢️ MODEL SIKIŞTIRMA OPERASYONU BAŞLADI!\n")

# En obez iki modelimizi sıkıştırıyoruz
diyet_yaptir('megazord_hybrid2.pkl', 'megazord_fit.pkl')
diyet_yaptir('rf_hybrid2.pkl', 'rf_fit.pkl')

print("🎉 Görev tamamlandı. Fit dosyaları Github'a göndermeye hazırız!")