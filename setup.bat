@echo off
echo.
echo ============================================
echo   Recon Copilot v3 - Windows Setup
echo ============================================
echo.
python --version 2>nul || (echo ERROR: Python not found. Download from python.org & pause & exit)
echo Installing dependencies...
pip install aiohttp numpy scikit-learn
echo.
echo Running demo test...
python main.py --demo
echo.
echo Setup complete! Run: python main.py --demo --all
pause
