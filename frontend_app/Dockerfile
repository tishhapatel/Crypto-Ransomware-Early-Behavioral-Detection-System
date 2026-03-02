# ── Stage 1: Build the React app ────────────────────────────
FROM node:20-alpine AS builder

WORKDIR /app

# Accept build-time API URL (defaults to /api so nginx proxy works)
ARG VITE_API_URL=/api
ENV VITE_API_URL=${VITE_API_URL}

COPY package*.json ./
RUN npm ci --silent

COPY . .
RUN npm run build

# ── Stage 2: Serve with nginx ────────────────────────────────
FROM nginx:1.25-alpine

# Copy built assets
COPY --from=builder /app/dist /usr/share/nginx/html

# nginx config is mounted via docker-compose volume
EXPOSE 80
CMD ["nginx", "-g", "daemon off;"]
