# Node.js 18.18.2 (end-of-life since 2025-04-30) with Express 4.17.1, both pinned. package-lock.json
# fixes every transitive package (body-parser, qs, send, path-to-regexp ...), so npm ci is reproducible.
FROM node:18.18.2-alpine

WORKDIR /app

COPY package.json package-lock.json ./

RUN npm ci --omit=dev --no-audit --no-fund

COPY server.js .

EXPOSE 3000

CMD ["npm", "start"]
