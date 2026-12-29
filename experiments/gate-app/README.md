# gate-app

A tiny web app used to test the release gate. It has one endpoint, `GET /health`.

## Run

    docker build -t gate-app .
    docker run --rm -p 127.0.0.1:3000:3000 gate-app

## Test

    npm ci
    npm test
