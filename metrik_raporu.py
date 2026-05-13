import joblib
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.metrics import confusion_matrix, classification_report, roc_curve, auc
import numpy as np

# Arayüzün görsel stili (Tez için şık ve akademik görünüm)
plt.style.use('ggplot')

def performans_raporu_cikar(model_yolu, X_test, y_test, model_adi="Model"):
    print(f"⏳ {model_adi} yükleniyor ve test ediliyor...")
    model = joblib.load(model_yolu)
    
    # 1. Tahminleri Al
    y_pred = model.predict(X_test)
    y_prob = model.predict_proba(X_test)[:, 1] # ROC-AUC için olasılıklar
    
    # 2. Metrikleri Ekrana Bas (F1, Precision, Recall)
    print(f"\n{'='*40}")
    print(f"🛡️ {model_adi} - SINIFLANDIRMA RAPORU")
    print(f"{'='*40}")
    print(classification_report(y_test, y_pred, target_names=['Güvenli (0)', 'Oltalama (1)']))
    
    # 3. Karmaşıklık Matrisi Çizimi (Confusion Matrix)
    cm = confusion_matrix(y_test, y_pred)
    plt.figure(figsize=(8, 6))
    sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', linewidths=2, 
                xticklabels=['Tahmin: Güvenli', 'Tahmin: Oltalama'],
                yticklabels=['Gerçek: Güvenli', 'Gerçek: Oltalama'],
                annot_kws={"size": 14, "weight": "bold"})
    plt.title(f'{model_adi} - Karmaşıklık Matrisi', fontsize=16, weight='bold')
    plt.tight_layout()
    plt.savefig(f'{model_adi}_Confusion_Matrix.png', dpi=300) # Teze koyman için yüksek kalite kaydeder
    print(f"✅ Karmaşıklık matrisi '{model_adi}_Confusion_Matrix.png' olarak kaydedildi.")
    
    # 4. ROC-AUC Eğrisi Çizimi
    fpr, tpr, thresholds = roc_curve(y_test, y_prob)
    roc_auc = auc(fpr, tpr)
    
    plt.figure(figsize=(8, 6))
    plt.plot(fpr, tpr, color='darkorange', lw=2, label=f'ROC Eğrisi (AUC = {roc_auc:.3f})')
    plt.plot([0, 1], [0, 1], color='navy', lw=2, linestyle='--')
    plt.xlim([0.0, 1.0])
    plt.ylim([0.0, 1.05])
    plt.xlabel('Yanlış Pozitif Oranı (False Positive Rate)', fontsize=12)
    plt.ylabel('Doğru Pozitif Oranı (True Positive Rate)', fontsize=12)
    plt.title(f'{model_adi} - ROC Eğrisi', fontsize=16, weight='bold')
    plt.legend(loc="lower right", fontsize=12)
    plt.tight_layout()
    plt.savefig(f'{model_adi}_ROC_Curve.png', dpi=300)
    print(f"✅ ROC eğrisi '{model_adi}_ROC_Curve.png' olarak kaydedildi.\n")


# ==========================================
# ÇALIŞTIRMA BÖLÜMÜ (KONTAK BURADA ÇEVRİLİYOR)
# ==========================================
print("📦 Test verileri kavanozdan çıkarılıyor...")
X_test_hazir = joblib.load('X_test_hibrit.pkl')
y_test_hazir = joblib.load('y_test.pkl')

print("🚀 Laboratuvar testleri başlıyor...\n")

# Random Forest test ediliyor
performans_raporu_cikar('rf_fit.pkl', X_test_hazir, y_test_hazir, "Random_Forest_Fit")

# İstediğin diğer modelleri de alt alta ekleyebilirsin:
performans_raporu_cikar('megazord_fit.pkl', X_test_hazir, y_test_hazir, "KARMA_Megazord")