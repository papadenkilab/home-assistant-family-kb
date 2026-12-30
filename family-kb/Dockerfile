ARG BUILD_FROM
FROM $BUILD_FROM

ENV LANG=C.UTF-8

# Standard library only; no pip dependencies.
COPY rootfs /
RUN chmod a+x /run.sh

CMD [ "/run.sh" ]
