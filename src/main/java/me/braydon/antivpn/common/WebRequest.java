package me.braydon.antivpn.common;

import com.google.gson.JsonElement;
import lombok.*;
import me.braydon.antivpn.AntiVPN;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * @author Braydon
 */
@Builder @ToString
public class WebRequest {
    private static final String USER_AGENT = "AntiVPN (+https://github.com/Rainnny7/AntiVPN)";
    
    /**
     * The URL of this request.
     */
    @NonNull private final String url;
    
    /**
     * The method of this request.
     */
    @Builder.Default @NonNull private String method = "GET";
    
    /**
     * The body publisher of this request.
     *
     * @see HttpRequest.BodyPublisher for body publisher
     */
    @Builder.Default @NonNull private HttpRequest.BodyPublisher bodyPublisher = HttpRequest.BodyPublishers.noBody();
    
    /**
     * The timeout of this request.
     */
    @Builder.Default @NonNull private Duration timeout = Duration.ofSeconds(30L);
    
    /**
     * The headers of this request.
     */
    @Singular @NonNull private Map<String, String> headers;
    
    /**
     * Send this request and get
     * JSON as the response.
     *
     * @return the response JSON
     * @see JsonElement for JSON
     */
    @NonNull
    public JsonElement sendAsJson() throws IOException, InterruptedException {
        return AntiVPN.GSON.fromJson(sendAsString(), JsonElement.class);
    }
    
    /**
     * Send this request and get
     * the response body as a string.
     *
     * @return the response body
     */
    @NonNull
    public String sendAsString() throws IOException, InterruptedException {
        return send(HttpResponse.BodyHandlers.ofString());
    }
    
    /**
     * Send this request.
     *
     * @param bodyHandler the body handler
     * @param <T>         the type of the response body
     * @return the response body
     * @throws IOException if the request fails or doesn't return 200
     * @see HttpResponse.BodyHandler for body handler
     * @see HttpResponse for response
     */
    @NonNull
    public <T> T send(@NonNull HttpResponse.BodyHandler<T> bodyHandler) throws IOException, InterruptedException {
        HttpRequest.Builder requestBuilder = HttpRequest.newBuilder()
                                                 .uri(URI.create(url))
                                                 .method(method, bodyPublisher)
                                                 .timeout(timeout);
        if (headers.keySet().stream().noneMatch("User-Agent"::equalsIgnoreCase)) {
            requestBuilder.header("User-Agent", USER_AGENT);
        }
        for (Map.Entry<String, String> entry : headers.entrySet()) { // Adding headers
            requestBuilder.header(entry.getKey(), entry.getValue());
        }
        HttpResponse<T> response = send(AntiVPN.HTTP_CLIENT, requestBuilder.build(), bodyHandler, timeout);
        if (response.statusCode() != 200) { // If the status code is not 200
            throw new IOException(String.format("Bad status code (%s) returned from %s", response.statusCode(), url));
        }
        return response.body();
    }
    
    /**
     * Send the given request, giving up if the whole response hasn't arrived in time.
     * <p>
     * {@link HttpRequest.Builder#timeout(Duration)} only covers the wait for the response
     * headers, so a body that stops part way through would block forever.
     * </p>
     *
     * @param client      the client to send with
     * @param request     the request
     * @param bodyHandler the body handler, which must read the whole body
     * @param timeout     how long the whole exchange can take
     * @param <T>         the type of the response body
     * @return the response
     * @throws IOException if the request fails or takes too long
     */
    @NonNull
    public static <T> HttpResponse<T> send(@NonNull HttpClient client, @NonNull HttpRequest request,
                                           @NonNull HttpResponse.BodyHandler<T> bodyHandler,
                                           @NonNull Duration timeout) throws IOException, InterruptedException {
        CompletableFuture<HttpResponse<T>> response = client.sendAsync(request, bodyHandler);
        try {
            return response.get(timeout.toMillis(), TimeUnit.MILLISECONDS);
        } catch (TimeoutException ex) {
            throw new IOException(String.format("Response took longer than %ss", timeout.toSeconds()), ex);
        } catch (ExecutionException ex) {
            throw new IOException(ex.getCause() == null ? ex.toString() : ex.getCause().toString(), ex);
        } finally {
            response.cancel(true); // Does nothing if it already completed
        }
    }
}
