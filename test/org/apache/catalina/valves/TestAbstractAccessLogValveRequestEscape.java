/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.catalina.valves;

import java.io.ByteArrayOutputStream;
import java.io.CharArrayWriter;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintWriter;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.connector.Request;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.catalina.valves.AbstractAccessLogValve.AccessLogElement;
import org.apache.tomcat.util.json.JSONParser;

/**
 * Tests that the request URI and query string are escaped when they are written to the access log by the %r, %q and
 * %U elements so that they can not be used to inject content into text or JSON access logs.
 */
public class TestAbstractAccessLogValveRequestEscape extends TomcatBaseTest {

    private static final String CRLF = "\r\n";

    private static final long SLEEP = 2;
    private static final long SLEEP_MAX = 5000;

    // Payloads that try to close the current JSON string and inject a new key
    private static final String JSON_INJECT_PATH = "/a\",\"injectedPath\":\"b";
    private static final String JSON_INJECT_QUERY = "c\",\"injectedQuery\":\"d";


    private static Request createRequest(String method, String uri, String query, String protocol) {
        org.apache.coyote.Request coyoteRequest = new org.apache.coyote.Request();
        if (method != null) {
            coyoteRequest.setMethod(method);
        }
        coyoteRequest.requestURI().setString(uri);
        coyoteRequest.queryString().setString(query);
        coyoteRequest.protocol().setString(protocol);
        Request request = new Request(null);
        request.setCoyoteRequest(coyoteRequest);
        return request;
    }


    private static String addElement(AccessLogElement element, Request request) {
        CharArrayWriter buf = new CharArrayWriter();
        element.addElement(buf, request, null, 0);
        return buf.toString();
    }


    private static void assertNoLineBreak(String logged) {
        Assert.assertEquals("Unexpected CR in [" + logged + "]", -1, logged.indexOf('\r'));
        Assert.assertEquals("Unexpected LF in [" + logged + "]", -1, logged.indexOf('\n'));
    }


    private static String escapeQuotes(String input) {
        return input.replace("\"", "\\\"");
    }


    @Test
    public void testRequestElementEscapesUriAndQuery() {
        Request request = createRequest("GET", "/a\nb\"c", "d\\e\r\u001bf", "HTTP/1.1");

        String logged = addElement(new AbstractAccessLogValve.RequestElement(), request);

        Assert.assertEquals("GET /a\\nb\\\"c?d\\\\e\\r\\u001bf HTTP/1.1", logged);
        assertNoLineBreak(logged);
    }


    @Test
    public void testRequestElementLogForging() {
        // Attempt to terminate the quoted %r field of the common log format
        // and start a forged log entry on a new line
        String uri = "/x HTTP/1.1\" 200 2\n127.0.0.1 - admin [01/Jan/2026:00:00:00 +0000] \"GET /admin";
        Request request = createRequest("GET", uri, null, "HTTP/1.1");

        String logged = addElement(new AbstractAccessLogValve.RequestElement(), request);

        Assert.assertEquals("GET /x HTTP/1.1\\\" 200 2\\n127.0.0.1 - admin [01/Jan/2026:00:00:00 +0000] " +
                "\\\"GET /admin HTTP/1.1", logged);
        assertNoLineBreak(logged);
        // Every quote must be escaped
        Assert.assertFalse(logged.replace("\\\"", "").contains("\""));
    }


    @Test
    public void testRequestElementEmptyQuery() {
        Request request = createRequest("GET", "/", "", "HTTP/1.1");

        String logged = addElement(new AbstractAccessLogValve.RequestElement(), request);

        Assert.assertEquals("GET /? HTTP/1.1", logged);
    }


    @Test
    public void testRequestElementNoQuery() {
        Request request = createRequest("GET", "/", null, "HTTP/1.1");

        String logged = addElement(new AbstractAccessLogValve.RequestElement(), request);

        Assert.assertEquals("GET / HTTP/1.1", logged);
    }


    @Test
    public void testQueryElementEscapesQuery() {
        Request request = createRequest("GET", "/", "a\"b\nc\\d\te", "HTTP/1.1");

        String logged = addElement(new AbstractAccessLogValve.QueryElement(), request);

        Assert.assertEquals("?a\\\"b\\nc\\\\d\\te", logged);
        assertNoLineBreak(logged);
    }


    @Test
    public void testQueryElementEmptyQuery() {
        Request request = createRequest("GET", "/", "", "HTTP/1.1");

        String logged = addElement(new AbstractAccessLogValve.QueryElement(), request);

        Assert.assertEquals("?", logged);
    }


    @Test
    public void testRequestURIElementEscapesUri() {
        Request request = createRequest("GET", "/a\"b\\c\r\nd\u0001e", null, "HTTP/1.1");

        String logged = addElement(new AbstractAccessLogValve.RequestURIElement(), request);

        Assert.assertEquals("/a\\\"b\\\\c\\r\\nd\\u0001e", logged);
        assertNoLineBreak(logged);
    }


    @Test
    public void testJsonElementsInjection() throws Exception {
        JsonAccessLogValve valve = new JsonAccessLogValve();
        valve.setPattern("%r %q %U");

        Request request = createRequest("GET", JSON_INJECT_PATH, JSON_INJECT_QUERY + "\\", "HTTP/1.1");

        CharArrayWriter buf = new CharArrayWriter();
        for (AccessLogElement element : valve.logElements) {
            element.addElement(buf, request, null, 0);
        }
        String logged = buf.toString();

        String path = escapeQuotes(JSON_INJECT_PATH);
        String query = escapeQuotes(JSON_INJECT_QUERY) + "\\\\";
        Assert.assertEquals("{\"request\":\"GET " + path + "?" + query + " HTTP/1.1\",\"query\":\"?" + query +
                "\",\"path\":\"" + path + "\"}", logged);

        assertJsonKeys(logged);
    }


    @Test
    public void testJsonInjectionWithRelaxedChars() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        // Non-default configuration that permits '"' in the request target
        Assert.assertTrue(tomcat.getConnector().setProperty("relaxedPathChars", "\""));
        Assert.assertTrue(tomcat.getConnector().setProperty("relaxedQueryChars", "\""));

        Context ctx = getProgrammaticRootContext();
        Tomcat.addServlet(ctx, "servlet", new TesterServlet());
        ctx.addServletMappingDecoded("/", "servlet");

        CharArrayWriter writer = new CharArrayWriter();
        TesterJsonAccessLogValve valve = new TesterJsonAccessLogValve(writer);
        valve.setPattern("%r %q %U");
        tomcat.getHost().getPipeline().addValve(valve);

        tomcat.start();

        String response = sendRequest("GET " + JSON_INJECT_PATH + "?" + JSON_INJECT_QUERY + " HTTP/1.1" + CRLF +
                "Host: localhost" + CRLF + "Connection: close" + CRLF + CRLF);
        Assert.assertTrue(response, response.startsWith("HTTP/1.1 200"));

        String logged = waitForLog(writer);

        String path = escapeQuotes(JSON_INJECT_PATH);
        String query = escapeQuotes(JSON_INJECT_QUERY);
        Assert.assertEquals("{\"request\":\"GET " + path + "?" + query + " HTTP/1.1\",\"query\":\"?" + query +
                "\",\"path\":\"" + path + "\"}", logged);

        assertJsonKeys(logged);
    }


    private static void assertJsonKeys(String logged) throws Exception {
        Map<String,Object> json = new JSONParser(logged).parseObject();
        Set<String> expectedKeys = new HashSet<>(Arrays.asList("request", "query", "path"));
        Assert.assertEquals(expectedKeys, json.keySet());
    }


    private String sendRequest(String request) throws IOException {
        try (Socket socket = new Socket("localhost", getPort())) {
            socket.setSoTimeout(10000);
            OutputStream os = socket.getOutputStream();
            os.write(request.getBytes(StandardCharsets.ISO_8859_1));
            os.flush();

            InputStream is = socket.getInputStream();
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            byte[] buffer = new byte[1024];
            int read;
            while ((read = is.read(buffer)) != -1) {
                baos.write(buffer, 0, read);
            }
            return baos.toString(StandardCharsets.ISO_8859_1.name());
        }
    }


    private static String waitForLog(CharArrayWriter writer) throws InterruptedException {
        // The response may be received by the client before the access log
        // entry has been written
        long startWait = System.currentTimeMillis();
        String result = writer.toString();
        while (result.isEmpty() && System.currentTimeMillis() - startWait < SLEEP_MAX) {
            Thread.sleep(SLEEP);
            result = writer.toString();
        }
        Assert.assertFalse("Access log line empty", result.isEmpty());
        return result;
    }


    private static final class TesterJsonAccessLogValve extends JsonAccessLogValve {

        private final CharArrayWriter writer;

        TesterJsonAccessLogValve(CharArrayWriter writer) {
            this.writer = writer;
        }

        @Override
        public void log(CharArrayWriter message) {
            try {
                message.writeTo(writer);
            } catch (IOException ioe) {
                throw new IllegalStateException(ioe);
            }
        }
    }


    private static final class TesterServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
            resp.setContentType("text/plain");
            resp.setCharacterEncoding("UTF-8");
            PrintWriter pw = resp.getWriter();
            pw.print("OK");
        }
    }
}
