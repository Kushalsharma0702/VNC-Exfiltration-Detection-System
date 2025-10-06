"""
ML Model Training Pipeline
==========================

Train and evaluate machine learning models for VNC exfiltration detection.

Supports multiple algorithms:
- Random Forest (ensemble)
- XGBoost (gradient boosting)
- Isolation Forest (unsupervised)
- One-Class SVM (novelty detection)
"""

import json
import os
import pickle
import warnings
from datetime import datetime
from typing import Dict, List, Optional, Tuple

import joblib
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.svm import OneClassSVM
from sklearn.model_selection import train_test_split, GridSearchCV, cross_val_score
from sklearn.preprocessing import StandardScaler, RobustScaler
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    roc_auc_score, confusion_matrix, classification_report,
    roc_curve, precision_recall_curve, auc
)
from imblearn.over_sampling import SMOTE

warnings.filterwarnings('ignore')

try:
    import xgboost as xgb
    XGBOOST_AVAILABLE = True
except ImportError:
    XGBOOST_AVAILABLE = False

try:
    import shap
    SHAP_AVAILABLE = True
except ImportError:
    SHAP_AVAILABLE = False


class VNCExfiltrationDetector:
    """
    ML model for VNC exfiltration detection.
    """

    def __init__(self, model_type: str = 'random_forest'):
        """
        Initialize with specified model type.
        
        Args:
            model_type: 'random_forest', 'xgboost', 'isolation_forest', 'one_class_svm'
        """
        self.model_type = model_type
        self.model = None
        self.scaler = StandardScaler()
        self.feature_names = []
        self.training_metrics = {}
        
    def load_training_data(self, data_path: str) -> Tuple[pd.DataFrame, np.ndarray]:
        """
        Load and prepare training data.
        
        Args:
            data_path: Path to training data (CSV or directory of feature JSONs)
            
        Returns:
            tuple: (features DataFrame, labels array)
        """
        if os.path.isfile(data_path) and data_path.endswith('.csv'):
            # Load from CSV
            df = pd.read_csv(data_path)
            
            if 'label' not in df.columns:
                raise ValueError("Training data must have 'label' column")
            
            y = df['label'].values
            X = df.drop(['label', 'session_id'], axis=1, errors='ignore')
            
        elif os.path.isdir(data_path):
            # Load from directory of JSON files
            features_list = []
            labels = []
            
            for filename in os.listdir(data_path):
                if not filename.endswith('.json'):
                    continue
                
                filepath = os.path.join(data_path, filename)
                
                with open(filepath, 'r') as f:
                    feature_dict = json.load(f)
                
                # Extract label from filename or feature dict
                if 'label' in feature_dict:
                    label = feature_dict.pop('label')
                elif 'exfil' in filename or 'malicious' in filename:
                    label = 1
                elif 'benign' in filename or 'normal' in filename:
                    label = 0
                else:
                    continue  # Skip unlabeled data
                
                features_list.append(feature_dict)
                labels.append(label)
            
            X = pd.DataFrame(features_list)
            y = np.array(labels)
        else:
            raise ValueError(f"Invalid data path: {data_path}")
        
        # Remove non-numeric columns
        X = X.select_dtypes(include=[np.number])
        
        # Store feature names
        self.feature_names = X.columns.tolist()
        
        print(f"Loaded {len(X)} samples with {len(self.feature_names)} features")
        print(f"Class distribution: {np.bincount(y)}")
        
        return X, y
    
    def preprocess_features(self, X: pd.DataFrame, fit: bool = True) -> np.ndarray:
        """
        Preprocess features (scaling, encoding).
        
        Args:
            X: Features DataFrame
            fit: Whether to fit scaler (True for training, False for inference)
            
        Returns:
            np.ndarray: Preprocessed features
        """
        # Handle missing values
        X = X.fillna(X.median())
        
        # Scale features
        if fit:
            X_scaled = self.scaler.fit_transform(X)
        else:
            X_scaled = self.scaler.transform(X)
        
        return X_scaled
    
    def train(self, X_train: pd.DataFrame, y_train: np.ndarray, 
              optimize_hyperparameters: bool = False):
        """
        Train the model.
        
        Args:
            X_train: Training features
            y_train: Training labels
            optimize_hyperparameters: Whether to perform hyperparameter tuning
        """
        print(f"\nTraining {self.model_type} model...")
        
        # Preprocess
        X_train_scaled = self.preprocess_features(X_train, fit=True)
        
        # Handle class imbalance
        if len(np.unique(y_train)) > 1:
            print("Handling class imbalance with SMOTE...")
            smote = SMOTE(random_state=42)
            X_train_scaled, y_train = smote.fit_resample(X_train_scaled, y_train)
            print(f"After SMOTE: {np.bincount(y_train)}")
        
        # Initialize model
        if self.model_type == 'random_forest':
            if optimize_hyperparameters:
                print("Optimizing hyperparameters...")
                param_grid = {
                    'n_estimators': [100, 200, 300],
                    'max_depth': [10, 20, 30, None],
                    'min_samples_split': [2, 5, 10],
                    'min_samples_leaf': [1, 2, 4],
                }
                
                base_model = RandomForestClassifier(random_state=42, n_jobs=-1)
                grid_search = GridSearchCV(
                    base_model, param_grid, cv=5, 
                    scoring='f1', n_jobs=-1, verbose=1
                )
                grid_search.fit(X_train_scaled, y_train)
                
                self.model = grid_search.best_estimator_
                print(f"Best parameters: {grid_search.best_params_}")
            else:
                self.model = RandomForestClassifier(
                    n_estimators=200,
                    max_depth=20,
                    min_samples_split=5,
                    random_state=42,
                    n_jobs=-1
                )
                self.model.fit(X_train_scaled, y_train)
        
        elif self.model_type == 'xgboost':
            if not XGBOOST_AVAILABLE:
                raise ImportError("XGBoost not installed. Install with: pip install xgboost")
            
            if optimize_hyperparameters:
                param_grid = {
                    'max_depth': [3, 5, 7],
                    'learning_rate': [0.01, 0.1, 0.3],
                    'n_estimators': [100, 200, 300],
                    'subsample': [0.8, 1.0],
                }
                
                base_model = xgb.XGBClassifier(random_state=42, n_jobs=-1)
                grid_search = GridSearchCV(
                    base_model, param_grid, cv=5,
                    scoring='f1', n_jobs=-1, verbose=1
                )
                grid_search.fit(X_train_scaled, y_train)
                
                self.model = grid_search.best_estimator_
                print(f"Best parameters: {grid_search.best_params_}")
            else:
                self.model = xgb.XGBClassifier(
                    max_depth=5,
                    learning_rate=0.1,
                    n_estimators=200,
                    random_state=42,
                    n_jobs=-1
                )
                self.model.fit(X_train_scaled, y_train)
        
        elif self.model_type == 'isolation_forest':
            self.model = IsolationForest(
                contamination=0.1,
                random_state=42,
                n_jobs=-1
            )
            self.model.fit(X_train_scaled)
        
        elif self.model_type == 'one_class_svm':
            self.model = OneClassSVM(
                kernel='rbf',
                gamma='auto',
                nu=0.1
            )
            self.model.fit(X_train_scaled)
        
        else:
            raise ValueError(f"Unknown model type: {self.model_type}")
        
        print("Training complete!")
    
    def evaluate(self, X_test: pd.DataFrame, y_test: np.ndarray) -> Dict:
        """
        Evaluate model performance.
        
        Args:
            X_test: Test features
            y_test: Test labels
            
        Returns:
            dict: Metrics including accuracy, precision, recall, F1, AUC-ROC
        """
        print("\nEvaluating model...")
        
        # Preprocess
        X_test_scaled = self.preprocess_features(X_test, fit=False)
        
        # Predict
        if self.model_type in ['isolation_forest', 'one_class_svm']:
            # Unsupervised models return -1 for outliers
            y_pred_raw = self.model.predict(X_test_scaled)
            y_pred = np.where(y_pred_raw == -1, 1, 0)  # Convert to binary labels
            y_scores = self.model.score_samples(X_test_scaled)
            y_scores = -y_scores  # Higher = more anomalous
        else:
            y_pred = self.model.predict(X_test_scaled)
            y_scores = self.model.predict_proba(X_test_scaled)[:, 1]
        
        # Calculate metrics
        accuracy = accuracy_score(y_test, y_pred)
        precision = precision_score(y_test, y_pred, zero_division=0)
        recall = recall_score(y_test, y_pred, zero_division=0)
        f1 = f1_score(y_test, y_pred, zero_division=0)
        
        # ROC AUC
        try:
            roc_auc = roc_auc_score(y_test, y_scores)
        except:
            roc_auc = 0.0
        
        # Confusion matrix
        cm = confusion_matrix(y_test, y_pred)
        
        metrics = {
            'accuracy': float(accuracy),
            'precision': float(precision),
            'recall': float(recall),
            'f1_score': float(f1),
            'roc_auc': float(roc_auc),
            'confusion_matrix': cm.tolist(),
            'classification_report': classification_report(y_test, y_pred),
        }
        
        self.training_metrics = metrics
        
        # Print metrics
        print(f"\nAccuracy:  {accuracy:.4f}")
        print(f"Precision: {precision:.4f}")
        print(f"Recall:    {recall:.4f}")
        print(f"F1 Score:  {f1:.4f}")
        print(f"ROC AUC:   {roc_auc:.4f}")
        print(f"\nConfusion Matrix:")
        print(cm)
        
        return metrics
    
    def predict(self, features: pd.DataFrame) -> Tuple[np.ndarray, np.ndarray]:
        """
        Predict anomaly labels and confidence scores.
        
        Args:
            features: Features DataFrame
            
        Returns:
            tuple: (labels, scores) where labels are binary (0=benign, 1=exfiltration)
                   and scores are anomaly scores (higher = more suspicious)
        """
        if self.model is None:
            raise ValueError("Model not trained. Call train() first.")
        
        # Preprocess
        X_scaled = self.preprocess_features(features, fit=False)
        
        # Predict
        if self.model_type in ['isolation_forest', 'one_class_svm']:
            y_pred_raw = self.model.predict(X_scaled)
            labels = np.where(y_pred_raw == -1, 1, 0)
            scores = -self.model.score_samples(X_scaled)
            
            # Normalize scores to 0-1 range
            scores = (scores - scores.min()) / (scores.max() - scores.min() + 1e-10)
        else:
            labels = self.model.predict(X_scaled)
            scores = self.model.predict_proba(X_scaled)[:, 1]
        
        return labels, scores
    
    def get_feature_importance(self) -> pd.DataFrame:
        """Return feature importance rankings."""
        if self.model is None:
            raise ValueError("Model not trained")
        
        if hasattr(self.model, 'feature_importances_'):
            importances = self.model.feature_importances_
            
            importance_df = pd.DataFrame({
                'feature': self.feature_names,
                'importance': importances
            }).sort_values('importance', ascending=False)
            
            return importance_df
        else:
            print("Model does not support feature importance")
            return pd.DataFrame()
    
    def explain_prediction(self, features: pd.DataFrame) -> Dict:
        """
        Explain individual prediction using SHAP values.
        
        Args:
            features: Features DataFrame (single row)
            
        Returns:
            dict: Feature contributions and explanation
        """
        if not SHAP_AVAILABLE:
            print("SHAP not installed. Install with: pip install shap")
            return {}
        
        if self.model is None:
            raise ValueError("Model not trained")
        
        # Preprocess
        X_scaled = self.preprocess_features(features, fit=False)
        
        # Create SHAP explainer
        if self.model_type in ['random_forest', 'xgboost']:
            explainer = shap.TreeExplainer(self.model)
            shap_values = explainer.shap_values(X_scaled)
            
            # For binary classification, get positive class SHAP values
            if isinstance(shap_values, list):
                shap_values = shap_values[1]
            
            explanation = {
                'base_value': explainer.expected_value[1] if isinstance(explainer.expected_value, list) else explainer.expected_value,
                'shap_values': dict(zip(self.feature_names, shap_values[0].tolist())),
                'feature_values': dict(zip(self.feature_names, features.iloc[0].tolist())),
            }
            
            return explanation
        else:
            print(f"SHAP explanation not supported for {self.model_type}")
            return {}
    
    def save_model(self, path: str):
        """Save trained model and preprocessors."""
        if self.model is None:
            raise ValueError("No model to save")
        
        os.makedirs(os.path.dirname(path), exist_ok=True)
        
        model_data = {
            'model': self.model,
            'scaler': self.scaler,
            'feature_names': self.feature_names,
            'model_type': self.model_type,
            'training_metrics': self.training_metrics,
            'timestamp': datetime.now().isoformat(),
        }
        
        joblib.dump(model_data, path)
        print(f"Model saved to {path}")
    
    def load_model(self, path: str):
        """Load pretrained model."""
        if not os.path.exists(path):
            raise FileNotFoundError(f"Model file not found: {path}")
        
        model_data = joblib.load(path)
        
        self.model = model_data['model']
        self.scaler = model_data['scaler']
        self.feature_names = model_data['feature_names']
        self.model_type = model_data['model_type']
        self.training_metrics = model_data.get('training_metrics', {})
        
        print(f"Model loaded from {path}")
        print(f"Model type: {self.model_type}")
        print(f"Features: {len(self.feature_names)}")


def plot_training_results(metrics: Dict, output_dir: str):
    """
    Create visualization plots for training results.
    
    Args:
        metrics: Training metrics dictionary
        output_dir: Directory to save plots
    """
    os.makedirs(output_dir, exist_ok=True)
    
    # Confusion matrix
    plt.figure(figsize=(8, 6))
    cm = np.array(metrics['confusion_matrix'])
    sns.heatmap(cm, annot=True, fmt='d', cmap='Blues')
    plt.title('Confusion Matrix')
    plt.ylabel('True Label')
    plt.xlabel('Predicted Label')
    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, 'confusion_matrix.png'))
    plt.close()
    
    # Metrics bar chart
    plt.figure(figsize=(10, 6))
    metrics_to_plot = ['accuracy', 'precision', 'recall', 'f1_score', 'roc_auc']
    values = [metrics[m] for m in metrics_to_plot]
    
    bars = plt.bar(metrics_to_plot, values, color=['#2ecc71', '#3498db', '#e74c3c', '#f39c12', '#9b59b6'])
    plt.ylim(0, 1.0)
    plt.title('Model Performance Metrics')
    plt.ylabel('Score')
    
    # Add value labels on bars
    for bar in bars:
        height = bar.get_height()
        plt.text(bar.get_x() + bar.get_width()/2., height,
                f'{height:.3f}', ha='center', va='bottom')
    
    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, 'metrics.png'))
    plt.close()
    
    print(f"Plots saved to {output_dir}")


def main():
    """Main training script."""
    import argparse
    
    parser = argparse.ArgumentParser(description='Train VNC exfiltration detection model')
    parser.add_argument('--data', required=True, help='Path to training data')
    parser.add_argument('--model-type', default='random_forest', 
                       choices=['random_forest', 'xgboost', 'isolation_forest', 'one_class_svm'])
    parser.add_argument('--output', default='ml/models/vnc_detector_v1.pkl')
    parser.add_argument('--optimize', action='store_true', help='Optimize hyperparameters')
    parser.add_argument('--test-split', type=float, default=0.15, help='Test set size')
    
    args = parser.parse_args()
    
    # Initialize detector
    detector = VNCExfiltrationDetector(model_type=args.model_type)
    
    # Load data
    X, y = detector.load_training_data(args.data)
    
    # Split data
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=args.test_split, random_state=42, stratify=y
    )
    
    print(f"\nTrain set: {len(X_train)} samples")
    print(f"Test set:  {len(X_test)} samples")
    
    # Train
    detector.train(X_train, y_train, optimize_hyperparameters=args.optimize)
    
    # Evaluate
    metrics = detector.evaluate(X_test, y_test)
    
    # Feature importance
    importance_df = detector.get_feature_importance()
    if not importance_df.empty:
        print("\nTop 10 Most Important Features:")
        print(importance_df.head(10).to_string(index=False))
        
        # Plot feature importance
        plt.figure(figsize=(10, 8))
        top_features = importance_df.head(15)
        plt.barh(top_features['feature'], top_features['importance'])
        plt.xlabel('Importance')
        plt.title('Feature Importance')
        plt.tight_layout()
        
        output_dir = os.path.dirname(args.output)
        reports_dir = os.path.join(output_dir, '../reports')
        os.makedirs(reports_dir, exist_ok=True)
        plt.savefig(os.path.join(reports_dir, 'feature_importance.png'))
        print(f"Feature importance plot saved")
    
    # Save plots
    reports_dir = os.path.join(os.path.dirname(args.output), '../reports')
    plot_training_results(metrics, reports_dir)
    
    # Save model
    detector.save_model(args.output)
    
    # Save metrics
    metrics_file = os.path.join(reports_dir, 'training_metrics.json')
    with open(metrics_file, 'w') as f:
        json.dump(metrics, f, indent=2, default=str)
    print(f"Metrics saved to {metrics_file}")


if __name__ == "__main__":
    main()
