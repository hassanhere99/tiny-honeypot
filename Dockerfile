FROM node:22-alpine
WORKDIR /app
COPY package.json ./
COPY bin ./bin
COPY src ./src
RUN mkdir data && chown node:node data
USER node
ENV HONEYPOT_HOST=0.0.0.0
VOLUME /app/data
EXPOSE 2222 2323 8080 2121
CMD ["node", "bin/cli.js", "start"]
