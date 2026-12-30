FROM node:24-alpine

WORKDIR /app

COPY package*.json ./
RUN npm ci --omit=dev

COPY . .

ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV ALLOW_CONTAINER_BIND=true
ENV PORT=9897

EXPOSE 9897

CMD ["npm", "start"]
