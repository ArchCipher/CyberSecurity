FROM alpine:3.24.4

RUN apk add --no-cache build-base libpcap-dev

WORKDIR /app
COPY main.c .
RUN gcc -Wall -Werror -Wextra -o inquisitor main.c -lpcap

CMD ["sleep", "infinity"]
