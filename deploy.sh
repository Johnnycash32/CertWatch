#!/bin/bash
# deploy.sh - Deploy CertWatch to Oracle Cloud ARM VM (or any Docker host)
# 
# Usage: ./deploy.sh [environment]
#   environment: production (default) or staging

set -e

ENVIRONMENT="${1:-production}"
PROJECT_DIR="/opt/certwatch"
COMPOSE_FILE="docker-compose.yml"
ENV_FILE=".env"

echo "🚀 CertWatch Deployment Script"
echo "   Environment: $ENVIRONMENT"
echo "   Target: ARM64 (Oracle Cloud VM)"
echo ""

# Check if running as root (needed for /opt)
if [ "$EUID" -ne 0 ]; then
    echo "⚠️  This script should be run as root (sudo) for /opt installation"
    echo "   Alternatively, change PROJECT_DIR to a user-writable location"
    read -p "   Continue anyway? (y/N): " -n 1 -r
    echo
    if [[ ! $REPLY =~ ^[Yy]$ ]]; then
        exit 1
    fi
fi

# Check Docker
if ! command -v docker &> /dev/null; then
    echo "❌ Docker not found. Installing..."
    curl -fsSL https://get.docker.com | sh
    systemctl enable docker
    systemctl start docker
fi

# Check Docker Compose
if ! command -v docker compose &> /dev/null; then
    echo "❌ Docker Compose not found. Installing..."
    curl -L "https://github.com/docker/compose/releases/latest/download/docker-compose-$(uname -s)-$(uname -m)" -o /usr/local/bin/docker-compose
    chmod +x /usr/local/bin/docker-compose
    ln -sf /usr/local/bin/docker-compose /usr/bin/docker-compose
fi

echo "✅ Docker: $(docker --version)"
echo "✅ Docker Compose: $(docker compose version)"

# Create project directory
echo "📁 Creating project directory: $PROJECT_DIR"
mkdir -p "$PROJECT_DIR"
cd "$PROJECT_DIR"

# Clone or update repository
if [ -d ".git" ]; then
    echo "📦 Updating existing repository..."
    git pull origin main
else
    echo "📦 Cloning repository..."
    git clone https://github.com/Johnnycash32/CertWatch.git .
fi

# Setup environment file
if [ ! -f "$ENV_FILE" ]; then
    echo "⚙️  Creating .env from template..."
    cp .env.example "$ENV_FILE"
    
    # Generate secure secrets
    SECRET_KEY=$(openssl rand -base64 48 | tr -d '\n')
    OPERATOR_TOKEN=$(openssl rand -base64 32 | tr -d '\n')
    
    # Update .env with generated secrets
    sed -i "s|SECRET_KEY=.*|SECRET_KEY=$SECRET_KEY|" "$ENV_FILE"
    sed -i "s|OPERATOR_TOKEN=.*|OPERATOR_TOKEN=$OPERATOR_TOKEN|" "$ENV_FILE"
    
    echo "   Generated SECRET_KEY and OPERATOR_TOKEN"
    echo "   ⚠️  IMPORTANT: Edit $PROJECT_DIR/$ENV_FILE to configure:"
    echo "      - SMTP settings (for email alerts)"
    echo "      - Paystack keys (for billing)"
    echo "      - APP_URL (your domain)"
else
    echo "✅ .env already exists"
fi

# Stop existing containers
echo "🛑 Stopping existing containers..."
docker compose down --remove-orphans || true

# Pull latest images (if using registry) or build
echo "🔨 Building images for ARM64..."
docker compose build --pull

# Start services
echo "🚀 Starting services..."
docker compose up -d

# Wait for health checks
echo "⏳ Waiting for services to be healthy..."
sleep 10

# Check status
echo "📊 Service Status:"
docker compose ps

# Test health endpoint
echo "🏥 Testing health endpoint..."
for i in {1..5}; do
    if curl -sf http://localhost:8000/health > /dev/null; then
        echo "✅ API is healthy!"
        break
    fi
    echo "   Waiting... ($i/5)"
    sleep 3
done

echo ""
echo "✅ Deployment complete!"
echo ""
echo "📋 Next steps:"
echo "   1. Edit $PROJECT_DIR/.env with your production values"
echo "   2. Set up reverse proxy (Caddy/Nginx) for HTTPS"
echo "   3. Configure DNS to point to this VM"
echo "   4. Run database migrations: docker compose exec api alembic upgrade head"
echo "   5. Seed plans: docker compose exec api python app/scripts/seed_local_org.py"
echo ""
echo "🔗 Access API at: http://$(curl -s ifconfig.me):8000/docs"
echo "🔑 Operator token: $(grep OPERATOR_TOKEN $ENV_FILE | cut -d'=' -f2)"