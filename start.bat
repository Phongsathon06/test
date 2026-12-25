@echo off
cd /d "%~dp0"

echo [1/5] Checking Node.js...
where node >nul 2>nul
if errorlevel 1 goto :nonode
node -v
node -e "const [a,b]=process.versions.node.split('.').map(Number);process.exit((a===20&&b>=19)||(a===22&&b>=12)||a>22?0:1)"
if errorlevel 1 goto :oldnode

echo [2/5] Checking .env file...
if exist ".env" goto :envok
copy /Y ".env.example" ".env" >nul
echo [INFO] Created .env. Fill in the 3 values, save, close Notepad, then press any key.
start "" notepad ".env"
pause
:envok

echo [3/5] Checking source files...
if exist "src\main.tsx" goto :install
if exist "dist\asom.html" goto :install
echo [ERROR] src\main.tsx not found. The web page code is missing.
echo Copy the whole "src" folder into: %cd%
goto :fail

:install
echo [4/5] Checking packages...
set "NODE_ENV="
set NEED_INSTALL=0
for %%P in (express dotenv @supabase\supabase-js vite @vitejs\plugin-react @tailwindcss\vite tailwindcss react react-dom lucide-react xlsx) do if not exist "node_modules\%%P\package.json" set NEED_INSTALL=1
if "%NEED_INSTALL%"=="0" goto :build
call npm.cmd install --include=dev --no-audit --no-fund
if errorlevel 1 goto :fail

:build
if not exist "src\main.tsx" goto :run
echo [INFO] Building web pages...
call npm.cmd run build
if errorlevel 1 goto :fail

:run
echo [5/5] Starting server at http://127.0.0.1:3000/asom.html
set NODE_ENV=production
set OPEN_BROWSER=1
node server.mjs
echo [INFO] Server stopped, exit code %errorlevel%.
pause
exit /b 0

:nonode
echo [ERROR] Node.js not found. Install LTS from https://nodejs.org
goto :fail
:oldnode
echo [ERROR] Node.js is too old. Install the current LTS from https://nodejs.org
:fail
pause
exit /b 1
