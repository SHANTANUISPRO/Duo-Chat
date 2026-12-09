# Minimal image. Needs no npm install: the app has zero dependencies.
FROM node:22-alpine
WORKDIR /app
COPY package.json server.js ./
COPY views ./views
COPY tools ./tools
COPY events ./events
RUN mkdir -p static/uploads static/event data && chown -R node:node /app
USER node
ENV DB_PATH=data/chat.db PRESENCE_FILE=data/presence.json TRUST_PROXY=false
EXPOSE 3000
CMD ["node", "server.js"]
