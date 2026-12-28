package me.braydon.antivpn.log;

import me.braydon.antivpn.common.ClientIpResolver;
import me.braydon.antivpn.metric.MetricService;
import me.braydon.antivpn.metric.impl.RequestTracker;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.core.MethodParameter;
import org.springframework.http.MediaType;
import org.springframework.http.converter.StringHttpMessageConverter;
import org.springframework.http.server.ServletServerHttpRequest;
import org.springframework.http.server.ServletServerHttpResponse;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

@ExtendWith(OutputCaptureExtension.class)
class TransactionLoggerTest {
    @Test
    void keepsAddressesAndPlayersOutOfTheLog(CapturedOutput output) {
        MetricService metrics = mock(MetricService.class);
        when(metrics.getTracker(RequestTracker.class)).thenReturn(mock(RequestTracker.class));
        ClientIpResolver resolver = mock(ClientIpResolver.class);
        when(resolver.resolve(any())).thenReturn("198.51.100.9");
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/check");
        request.addParameter("ip", "203.0.113.7");
        request.addParameter("metadata.player", "Steve");
        
        new TransactionLogger(metrics, resolver).beforeBodyWrite("{}", mock(MethodParameter.class), MediaType.APPLICATION_JSON,
            StringHttpMessageConverter.class, new ServletServerHttpRequest(request), new ServletServerHttpResponse(new MockHttpServletResponse()));
        assertThat(output).contains("GET", "/check").doesNotContain("203.0.113.7", "Steve", "198.51.100.9");
    }
}
