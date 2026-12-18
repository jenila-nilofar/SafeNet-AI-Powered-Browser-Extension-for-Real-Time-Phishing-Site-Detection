from fastapi import FastAPI, Query, HTTPException
from pydantic import BaseModel
import joblib
import pandas as pd
import re
from tensorflow.keras.models import load_model
from urllib.parse import urlparse
import requests
from bs4 import BeautifulSoup
from datetime import datetime
import whois
from fastapi.middleware.cors import CORSMiddleware
import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = FastAPI(title="Phishing Detection API", version="1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

def load_model_with_fallback():
    """Try multiple methods to load the model"""
    model_paths = [
        'best_nn_model_rfe_fixed.keras',  # Fixed version (if exists)
        'best_nn_model_rfe.h5',            # H5 format (if exists)
        'best_nn_model_rfe.keras'          # Original
    ]
    
    for model_path in model_paths:
        try:
            logger.info(f"Attempting to load: {model_path}")
            import os
            if not os.path.exists(model_path):
                logger.warning(f"File not found: {model_path}")
                continue
            
            # Method 1: Load with compile=False
            try:
                model = load_model(model_path, compile=False)
                logger.info(f"✅ Model loaded successfully from {model_path} (compile=False)")
                return model
            except Exception as e1:
                logger.warning(f"Method 1 failed: {e1}")
            
            # Method 2: Load with safe_mode=False
            try:
                model = load_model(model_path, compile=False, safe_mode=False)
                logger.info(f"✅ Model loaded successfully from {model_path} (safe_mode=False)")
                return model
            except Exception as e2:
                logger.warning(f"Method 2 failed: {e2}")
            
            # Method 3: Load with custom objects
            try:
                import tensorflow as tf
                custom_objects = {'InputLayer': tf.keras.layers.InputLayer}
                model = tf.keras.models.load_model(model_path, custom_objects=custom_objects, compile=False)
                logger.info(f"✅ Model loaded successfully from {model_path} (custom_objects)")
                return model
            except Exception as e3:
                logger.warning(f"Method 3 failed: {e3}")
                
        except Exception as e:
            logger.error(f"Failed to load {model_path}: {e}")
            continue
    
    logger.error("All model loading attempts failed")
    return None

try:
    model = load_model_with_fallback()
    if model:
        logger.info("Model loaded and ready for predictions")
    else:
        logger.error("Could not load model - API will return errors for predictions")
except Exception as e:
    logger.error(f"Error in model loading: {e}")
    model = None

selected_features_nb = [
    'length_url', 'length_hostname', 'nb_www', 'ratio_digits_url',
    'length_words_raw', 'longest_word_path', 'avg_word_path',
    'phish_hints', 'nb_hyperlinks', 'ratio_intHyperlinks',
    'ratio_extHyperlinks', 'safe_anchor', 'domain_registration_length',
    'domain_age', 'web_traffic',  # Note: Alexa API deprecated, always returns 0
    'google_index', 'page_rank'
]

def extract_features(url):
    try:
        hostname = urlparse(url).netloc
        if not hostname:
            raise ValueError("Invalid URL: No hostname found")
        
        domain_parts = hostname.split('.')
        if len(domain_parts) >= 2:
            domain = '.'.join(domain_parts[-2:])
        else:
            domain = hostname

        def length_url(url): 
            return len(url)
        
        def length_hostname(url): 
            return len(urlparse(url).netloc)
        
        def nb_www(url): 
            return url.lower().count('www')
        
        def ratio_digits_url(url): 
            return sum(c.isdigit() for c in url) / len(url) if len(url) > 0 else 0
        
        def phish_hints(url): 
            keywords = ['secure', 'account', 'update', 'login', 'signin', 'bank', 'verify', 'confirm']
            return sum(1 for keyword in keywords if keyword in url.lower())

        def domain_registration_length(domain_name):
            try:
                domain_info = whois.whois(domain_name)
                if domain_info.expiration_date and domain_info.creation_date:
                    expiration = domain_info.expiration_date[0] if isinstance(domain_info.expiration_date, list) else domain_info.expiration_date
                    creation = domain_info.creation_date[0] if isinstance(domain_info.creation_date, list) else domain_info.creation_date
                    return (expiration - creation).days / 365.0
            except Exception as e:
                logger.warning(f"Error getting domain registration length: {e}")
            return 0

        def domain_age(domain_name):
            try:
                domain_info = whois.whois(domain_name)
                if domain_info.creation_date:
                    creation = domain_info.creation_date[0] if isinstance(domain_info.creation_date, list) else domain_info.creation_date
                    return (datetime.now() - creation).days / 365.0
            except Exception as e:
                logger.warning(f"Error getting domain age: {e}")
            return 0

        def web_traffic(url):
            # Alexa API was shut down on May 1, 2022
            # Returning 0 as default since the service is no longer available
            return 0
        
        def extract_page_features(url):
            try:
                headers = {
                    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
                }
                response = requests.get(url, timeout=5, headers=headers, verify=True)
                soup = BeautifulSoup(response.content, 'html.parser')

                all_links = [a.get('href', '') for a in soup.find_all('a', href=True)]
                all_links = [link for link in all_links if link]

                internal_links = [link for link in all_links if hostname in link or link.startswith('/')]
                external_links = [link for link in all_links if hostname not in link and not link.startswith('/') and link.startswith('http')]

                nb_hyperlinks = len(all_links)
                ratio_intHyperlinks = len(internal_links) / nb_hyperlinks if nb_hyperlinks > 0 else 0
                ratio_extHyperlinks = len(external_links) / nb_hyperlinks if nb_hyperlinks > 0 else 0
                
                words_raw = [word for word in re.split(r'\W+', ' '.join(all_links)) if word]
                longest_word_path = max(len(word) for word in words_raw) if words_raw else 0
                avg_word_path = sum(len(word) for word in words_raw) / len(words_raw) if words_raw else 0
                length_words_raw = len(words_raw)

                return nb_hyperlinks, ratio_intHyperlinks, ratio_extHyperlinks, longest_word_path, avg_word_path, length_words_raw
            except Exception as e:
                logger.warning(f"Error extracting page features: {e}")
                return 0, 0, 0, 0, 0, 0
        
        nb_hyperlinks, ratio_intHyperlinks, ratio_extHyperlinks, longest_word_path, avg_word_path, length_words_raw = extract_page_features(url)

        features = {
            'length_url': length_url(url),
            'length_hostname': length_hostname(url),
            'nb_www': nb_www(url),
            'ratio_digits_url': ratio_digits_url(url),
            'length_words_raw': length_words_raw,
            'longest_word_path': longest_word_path,
            'avg_word_path': avg_word_path,
            'phish_hints': phish_hints(url),
            'nb_hyperlinks': nb_hyperlinks,
            'ratio_intHyperlinks': ratio_intHyperlinks,
            'ratio_extHyperlinks': ratio_extHyperlinks,
            'safe_anchor': url.count('#'),
            'domain_registration_length': domain_registration_length(domain),
            'domain_age': domain_age(domain),
            'web_traffic': web_traffic(url),
            'google_index': 1,
            'page_rank': 0
        }
        
        return features
    
    except Exception as e:
        logger.error(f"Error in extract_features: {e}")
        raise HTTPException(status_code=400, detail=f"Error extracting features: {str(e)}")

def predict_url(url):
    try:
        if model is None:
            raise HTTPException(status_code=500, detail="Model not loaded")
        
        features = extract_features(url)
        features_df = pd.DataFrame([features])

        features_df = features_df[selected_features_nb]

        prediction_proba = model.predict(features_df, verbose=0).flatten()
        prediction_label = (prediction_proba > 0.5).astype(int)

        return "Legitimate" if prediction_label[0] == 0 else "Phishing", float(prediction_proba[0])
    
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error in predict_url: {e}")
        raise HTTPException(status_code=500, detail=f"Prediction error: {str(e)}")

@app.get("/")
def root():
    return {
        "message": "Phishing Detection API",
        "status": "running",
        "endpoints": {
            "/predict": "GET - Analyze URL for phishing",
            "/health": "GET - Check API health"
        }
    }

@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "model_loaded": model is not None
    }

@app.get("/predict")
def predict(url: str = Query(..., title="URL to analyze", description="Full URL including protocol (http/https)")):
    try:
        if not url.startswith(('http://', 'https://')):
            raise HTTPException(status_code=400, detail="URL must start with http:// or https://")
        
        logger.info(f"Analyzing URL: {url}")
        label, probability = predict_url(url)
        
        return {
            "url": url,
            "prediction": label,
            "probability": round(probability, 4),
            "confidence": f"{round(probability * 100, 2)}%",
            "is_safe": label == "Legitimate"
        }
    
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Unexpected error: {e}")
        raise HTTPException(status_code=500, detail="Internal server error")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8000)