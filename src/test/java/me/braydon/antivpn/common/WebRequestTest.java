package me.braydon.antivpn.common;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.concurrent.CountDownLatch;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

class WebRequestTest {
    @Test @Timeout(20L)
    void givesUpOnAResponseBodyThatStalls() throws Exception {
        CountDownLatch finished = new CountDownLatch(1);
        HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", exchange -> {
            exchange.sendResponseHeaders(200, 1000L);
            exchange.getResponseBody().write('1');
            exchange.getResponseBody().flush();
            try {
                finished.await();
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
            }
        });
        server.start();
        try {
            String url = "http://127.0.0.1:" + server.getAddress().getPort() + "/";
            assertThatThrownBy(() -> WebRequest.builder().url(url).timeout(Duration.ofSeconds(1L)).build().sendAsString())
                .isInstanceOf(IOException.class)
                .hasMessageContaining("took longer than 1s");
        } finally {
            finished.countDown();
            server.stop(0);
        }
    }
}
