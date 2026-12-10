FROM maven:3.9-eclipse-temurin-17 AS build
WORKDIR /build
COPY pom.xml .
RUN mvn -q dependency:go-offline
COPY src ./src
RUN mvn -q -DskipTests package

FROM eclipse-temurin:17-jre
WORKDIR /app
COPY --from=build /build/target/vuln-shop-java-1.0.0.jar app.jar
RUN mkdir -p /data/uploads
EXPOSE 8080
CMD ["java", "-jar", "app.jar"]
