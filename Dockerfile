FROM node:24-alpine

# Also keeps stack traces out of Express's error responses
ENV NODE_ENV=production

WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts && npm cache clean --force
COPY comments-server.js moderation.js try-moderation.js ./

# The image's unprivileged user. The files above stay root's: the app cannot modify itself.
USER node

EXPOSE 3000
CMD ["node", "comments-server.js"]
