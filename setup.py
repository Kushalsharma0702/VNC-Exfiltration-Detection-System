"""
Quick Start Script
=================

Setup and run the VNC exfiltration detection system.
"""

import os
import sys
import subprocess
from pathlib import Path


def print_header(text):
    """Print formatted header."""
    print("\n" + "=" * 60)
    print(f"  {text}")
    print("=" * 60 + "\n")


def check_python_version():
    """Check Python version."""
    if sys.version_info < (3, 9):
        print("❌ Python 3.9+ required")
        print(f"   Current version: {sys.version}")
        sys.exit(1)
    print(f"✓ Python {sys.version_info.major}.{sys.version_info.minor}")


def create_directories():
    """Create necessary directories."""
    print_header("Creating Directories")
    
    dirs = [
        'ml/models',
        'ml/reports',
        'ml/features',
        'monitor/pcap',
        'monitor/alerts',
        'data',
        'logs',
        'training_data',
    ]
    
    for dir_path in dirs:
        os.makedirs(dir_path, exist_ok=True)
        print(f"✓ Created: {dir_path}")


def install_dependencies():
    """Install Python dependencies."""
    print_header("Installing Dependencies")
    
    print("Installing packages from requirements.txt...")
    
    try:
        subprocess.run(
            [sys.executable, "-m", "pip", "install", "-r", "requirements.txt"],
            check=True
        )
        print("✓ Dependencies installed successfully")
    except subprocess.CalledProcessError:
        print("❌ Failed to install dependencies")
        sys.exit(1)


def check_model_exists():
    """Check if trained model exists."""
    model_path = Path('ml/models/vnc_detector_v1.pkl')
    
    if model_path.exists():
        print(f"✓ Model found: {model_path}")
        return True
    else:
        print(f"⚠ Model not found: {model_path}")
        print("   You need to train a model first.")
        return False


def print_next_steps():
    """Print next steps for the user."""
    print_header("Next Steps")
    
    print("1. Train Model (if not already trained):")
    print("   python ml/train_model.py \\")
    print("     --data training_data/ \\")
    print("     --model-type random_forest \\")
    print("     --output ml/models/vnc_detector_v1.pkl")
    print()
    
    print("2. Start ML Pipeline (watch for PCAPs):")
    print("   python ml/integration.py \\")
    print("     --config ml/config/production.yaml \\")
    print("     --watch monitor/pcap")
    print()
    
    print("3. Start Dashboard:")
    print("   streamlit run dashboard/app.py")
    print()
    
    print("4. Or use Docker Compose:")
    print("   docker-compose up -d")
    print()
    
    print("5. Access Dashboard:")
    print("   http://localhost:8501")
    print()


def run_tests():
    """Run test suite."""
    print_header("Running Tests")
    
    try:
        subprocess.run(
            [sys.executable, "-m", "pytest", "tests/", "-v"],
            check=True
        )
        print("✓ All tests passed")
    except subprocess.CalledProcessError:
        print("⚠ Some tests failed")
    except FileNotFoundError:
        print("⚠ pytest not installed. Run: pip install pytest")


def main():
    """Main setup function."""
    print_header("VNC Exfiltration Detection - Setup")
    
    # Check Python version
    check_python_version()
    
    # Create directories
    create_directories()
    
    # Ask user what to do
    print("\nWhat would you like to do?")
    print("1. Install dependencies")
    print("2. Run tests")
    print("3. Show next steps")
    print("4. All of the above")
    
    choice = input("\nEnter choice (1-4): ").strip()
    
    if choice in ['1', '4']:
        install_dependencies()
    
    if choice in ['2', '4']:
        run_tests()
    
    if choice in ['3', '4']:
        print_next_steps()
    
    print_header("Setup Complete!")
    print("System is ready to use. Follow the next steps above.")


if __name__ == "__main__":
    main()
