FROM node:24.22.3-bookworm-slim
WORKDIR /app
ENV NODE_ENV=production HOST=0.0.0.0 PORT=4173
COPY package.json package-lock.json ./
COPY src ./src
COPY public ./public
COPY operator/wire.mjs ./operator/wire.mjs
USER node
EXPOSE 4173
CMD ["node","src/server.mjs"]
