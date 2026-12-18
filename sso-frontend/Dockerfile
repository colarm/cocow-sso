FROM node:22-alpine AS builder
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM node:22-alpine
WORKDIR /app
RUN npm install -g serve@14.2.4
COPY --from=builder /app/dist /app/dist
USER node
EXPOSE 8080
CMD ["serve", "-s", "/app/dist", "-l", "8080"]
