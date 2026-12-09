FROM node:20 AS build
USER root
WORKDIR /app
COPY . .
FROM node:20-slim
USER 10001:10001
