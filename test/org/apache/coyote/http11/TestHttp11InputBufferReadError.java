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
package org.apache.coyote.http11;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.Deque;

import org.junit.Assert;
import org.junit.Test;

import org.apache.coyote.Request;
import org.apache.coyote.http11.filters.IdentityInputFilter;
import org.apache.tomcat.util.http.parser.HttpParser;
import org.apache.tomcat.util.net.ApplicationBufferHandler;
import org.apache.tomcat.util.net.SocketBufferHandler;
import org.apache.tomcat.util.net.SocketWrapperBase;
import org.easymock.EasyMock;
import org.easymock.IAnswer;

/**
 * Regression test for CVE-2024-21733. A failed socket read while reading the
 * request body must leave the input buffer in a consistent state so that bytes
 * left over in the shared buffer from a previous request (potentially from a
 * different user) are never exposed as part of the current request.
 */
public class TestHttp11InputBufferReadError {

    private static final String SECRET = "JSESSIONID=SECRET-OF-PREVIOUS-USER;";


    @Test
    public void testFailedReadDoesNotExposePreviousRequest() throws Exception {

        StringBuilder secretBody = new StringBuilder();
        for (int i = 0; i < 10; i++) {
            secretBody.append(SECRET);
        }
        String firstRequest = "POST /first HTTP/1.1\r\n" +
                "Host: localhost\r\n" +
                "Content-Length: " + secretBody.length() + "\r\n" +
                "\r\n" +
                secretBody;
        // Incomplete request: only 7 of the 100 declared body bytes arrive
        // before the read fails (e.g. timeout or client abort)
        String secondRequest = "POST /second HTTP/1.1\r\n" +
                "Host: localhost\r\n" +
                "Content-Length: 100\r\n" +
                "\r\n" +
                "partial";

        final Deque<byte[]> reads = new ArrayDeque<>();
        reads.add(firstRequest.getBytes(StandardCharsets.ISO_8859_1));
        reads.add(secondRequest.getBytes(StandardCharsets.ISO_8859_1));

        SocketWrapperBase<?> wrapper = EasyMock.createNiceMock(SocketWrapperBase.class);
        EasyMock.expect(wrapper.getSocketBufferHandler()).andStubReturn(
                new SocketBufferHandler(1024, 1024, false));
        EasyMock.expect(Integer.valueOf(wrapper.read(EasyMock.anyBoolean(),
                EasyMock.anyObject(ByteBuffer.class)))).andStubAnswer(new IAnswer<Integer>() {
                    @Override
                    public Integer answer() throws Throwable {
                        byte[] data = reads.poll();
                        if (data == null) {
                            throw new IOException("Simulated read failure");
                        }
                        ByteBuffer to = (ByteBuffer) EasyMock.getCurrentArguments()[1];
                        to.put(data);
                        return Integer.valueOf(data.length);
                    }
                });
        EasyMock.replay(wrapper);

        Request request = new Request();
        Http11InputBuffer inputBuffer =
                new Http11InputBuffer(request, 8 * 1024, true, new HttpParser(null, null));
        inputBuffer.addFilter(new IdentityInputFilter(2 * 1024 * 1024));
        inputBuffer.init(wrapper);

        // First request - read completely. Its bytes stay in the backing array
        // of the input buffer once the request has been processed.
        Assert.assertTrue(inputBuffer.parseRequestLine(false, 20000, 20000));
        Assert.assertTrue(inputBuffer.parseHeaders());
        inputBuffer.addActiveFilter(inputBuffer.getFilters()[0]);
        Assert.assertEquals(secretBody.toString(), readBody(inputBuffer));
        inputBuffer.endRequest();
        inputBuffer.nextRequest();

        // Second request - the body is incomplete and the next read fails
        Assert.assertTrue(inputBuffer.parseRequestLine(true, 20000, 20000));
        Assert.assertTrue(inputBuffer.parseHeaders());
        inputBuffer.addActiveFilter(inputBuffer.getFilters()[0]);

        TesterApplicationBufferHandler handler = new TesterApplicationBufferHandler();
        Assert.assertEquals(7, inputBuffer.doRead(handler));
        Assert.assertEquals("partial", toString(handler.getByteBuffer()));

        try {
            inputBuffer.doRead(handler);
            Assert.fail("The simulated read failure was not reported");
        } catch (IOException expected) {
            // Expected
        }

        // After the failed read no data may be reported as available...
        Assert.assertEquals(0, inputBuffer.available(false));

        // ...and any further read must not return stale bytes
        String stale = null;
        try {
            handler = new TesterApplicationBufferHandler();
            int n = inputBuffer.doRead(handler);
            if (n > 0) {
                stale = toString(handler.getByteBuffer());
            }
        } catch (IOException expected) {
            // Expected - the socket is still in error
        }
        Assert.assertNull("Data from a previous request was exposed: [" + stale + "]", stale);
    }


    private static String readBody(Http11InputBuffer inputBuffer) throws IOException {
        StringBuilder body = new StringBuilder();
        TesterApplicationBufferHandler handler = new TesterApplicationBufferHandler();
        while (inputBuffer.doRead(handler) > 0) {
            body.append(toString(handler.getByteBuffer()));
        }
        return body.toString();
    }


    private static String toString(ByteBuffer buffer) {
        return new String(buffer.array(), buffer.arrayOffset() + buffer.position(),
                buffer.remaining(), StandardCharsets.ISO_8859_1);
    }


    private static class TesterApplicationBufferHandler implements ApplicationBufferHandler {

        private ByteBuffer byteBuffer;

        @Override
        public void setByteBuffer(ByteBuffer buffer) {
            byteBuffer = buffer;
        }

        @Override
        public ByteBuffer getByteBuffer() {
            return byteBuffer;
        }

        @Override
        public void expand(int size) {
            // NO-OP
        }
    }
}
