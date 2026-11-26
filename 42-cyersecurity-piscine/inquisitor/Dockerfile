FROM alpine:3.24.4

RUN apk add --no-cache build-base libpcap-dev

WORKDIR /app
COPY main.c .
COPY inquisitor.h .
RUN gcc main.c -o inquisitor -Wall -Werror -Wextra -lpcap

CMD ["sleep", "infinity"]
