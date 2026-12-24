# Node 24 natively executes TypeScript without experimental flags (zero build step, zero runtime npm deps)
FROM node:24-alpine AS runner

ENV NODE_ENV=production
ENV PORT=8080

# Non-root user for Cloud Run hardening
RUN addgroup -S scopegate && adduser -S scopegate -G scopegate
WORKDIR /app

COPY package.json tsconfig.json ./
COPY src ./src

USER scopegate
EXPOSE 8080

CMD ["node", "src/server.ts"]
