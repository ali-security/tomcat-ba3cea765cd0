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
package org.apache.catalina.realm;

import java.lang.reflect.Field;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Hashtable;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

import javax.naming.InvalidNameException;
import javax.naming.NameNotFoundException;
import javax.naming.NameParser;
import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.directory.Attribute;
import javax.naming.directory.Attributes;
import javax.naming.directory.BasicAttributes;
import javax.naming.directory.DirContext;
import javax.naming.directory.InvalidSearchFilterException;
import javax.naming.directory.SearchResult;
import javax.naming.ldap.LdapName;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.unittest.TesterContext;

/**
 * Tests for CVE-2021-30640. The user name provided by the client and the
 * values returned by the directory were inserted into LDAP search filters and
 * distinguished names without the necessary escaping. That allowed a client to
 * authenticate using variations of a valid user name (which also bypasses the
 * protection provided by the LockOutRealm since that tracks failed
 * authentication attempts by user name) and could extend the roles found for a
 * user.
 * <p>
 * The directory is emulated by {@link TesterDirectory} which implements the
 * parts of LDAP distinguished name and search filter matching these tests
 * rely on.
 */
public class TestJNDIRealmFilterEscape {

    private static final String PEOPLE = "ou=people,dc=example,dc=com";
    private static final String GROUPS = "ou=groups,dc=example,dc=com";
    private static final String PASSWORD = "secret";


    @Test
    public void testUserSearchWildcardVariationsRejected() throws Exception {
        TesterDirectory directory = new TesterDirectory();
        directory.addUser("uid=admin," + PEOPLE, "admin", PASSWORD);

        JNDIRealm realm = buildRealm(directory);
        realm.setUserBase(PEOPLE);
        realm.setUserSearch("(uid={0})");
        realm.setUserPassword("userPassword");
        realm.start();

        // Variations of the user name that use filter wildcards
        Assert.assertNull(realm.authenticate("adm*", PASSWORD));
        Assert.assertEquals("(uid=adm\\2a)", directory.getLastFilter());
        Assert.assertNull(realm.authenticate("*", PASSWORD));
        Assert.assertEquals("(uid=\\2a)", directory.getLastFilter());
        Assert.assertNull(realm.authenticate("a*n", PASSWORD));
        Assert.assertEquals("(uid=a\\2an)", directory.getLastFilter());

        // The other special characters are escaped too
        Assert.assertNull(realm.authenticate("admin)(uid=\\", PASSWORD));
        Assert.assertEquals("(uid=admin\\29\\28uid=\\5c)", directory.getLastFilter());

        // The real user name still works
        Assert.assertNotNull(realm.authenticate("admin", PASSWORD));
        Assert.assertFalse(directory.isClosed());
    }


    @Test
    public void testUserPatternVariationsRejected() throws Exception {
        TesterDirectory directory = new TesterDirectory();
        directory.addUser("uid=admin," + PEOPLE, "admin", PASSWORD);
        // An entry the user pattern is not meant to reach
        directory.addUser("uid=admin,ou=staff," + PEOPLE, "admin", PASSWORD);

        JNDIRealm realm = buildRealm(directory);
        realm.setUserPattern("uid={0}," + PEOPLE);
        realm.setUserPassword("userPassword");
        realm.start();

        // Unescaped leading / trailing spaces in an attribute value are ignored
        // by the directory so these would be variations of the user name
        Assert.assertNull(realm.authenticate(" admin", PASSWORD));
        Assert.assertEquals("uid=\\20admin," + PEOPLE, directory.getLastLookup());
        Assert.assertNull(realm.authenticate("admin ", PASSWORD));
        Assert.assertEquals("uid=admin\\20," + PEOPLE, directory.getLastLookup());

        // An unescaped ',' would add components to the distinguished name
        Assert.assertNull(realm.authenticate("admin,ou=staff", PASSWORD));
        Assert.assertEquals("uid=admin\\2Cou=staff," + PEOPLE, directory.getLastLookup());

        // An unescaped '+' would create a multi-valued RDN
        Assert.assertNull(realm.authenticate("admin+cn=x", PASSWORD));
        Assert.assertEquals("uid=admin\\2Bcn=x," + PEOPLE, directory.getLastLookup());

        // The real user name still works
        Assert.assertNotNull(realm.authenticate("admin", PASSWORD));
        Assert.assertFalse(directory.isClosed());
    }


    @Test
    public void testRoleSearchUserNameEscaped() throws Exception {
        TesterDirectory directory = new TesterDirectory();
        directory.addGroup("cn=admins," + GROUPS, "admins", "memberUid", "jadmin");
        directory.addGroup("cn=users," + GROUPS, "users", "memberUid", "j*");

        JNDIRealm realm = buildRealm(directory);
        realm.setRoleBase(GROUPS);
        realm.setRoleName("cn");
        realm.setRoleSearch("(memberUid={1})");
        realm.start();

        List<String> roles = realm.getRoles(directory.getDirContext(),
                new JNDIRealm.User("j*", "uid=j\\2A," + PEOPLE, null, null, null));

        Assert.assertEquals("(memberUid=j\\2a)", directory.getLastFilter());
        Assert.assertEquals(Collections.singletonList("users"), roles);
    }


    @Test
    public void testRoleSearchUserRoleIdEscaped() throws Exception {
        TesterDirectory directory = new TesterDirectory();
        directory.addGroup("cn=admins," + GROUPS, "admins", "memberUid", "1000");
        directory.addGroup("cn=users," + GROUPS, "users", "memberUid", "1*");

        JNDIRealm realm = buildRealm(directory);
        realm.setRoleBase(GROUPS);
        realm.setRoleName("cn");
        realm.setRoleSearch("(memberUid={2})");
        realm.start();

        List<String> roles = realm.getRoles(directory.getDirContext(),
                new JNDIRealm.User("joe", "uid=joe," + PEOPLE, null, null, "1*"));

        Assert.assertEquals("(memberUid=1\\2a)", directory.getLastFilter());
        Assert.assertEquals(Collections.singletonList("users"), roles);
    }


    @Test
    public void testNestedRoleSearchGroupNameEscaped() throws Exception {
        String userDn = "uid=alice," + PEOPLE;
        TesterDirectory directory = new TesterDirectory();
        directory.addGroup("cn=dev*," + GROUPS, "dev*", "member", userDn);
        directory.addGroup("cn=admins," + GROUPS, "admins", "member", "cn=devops," + GROUPS);

        JNDIRealm realm = buildRealm(directory);
        realm.setRoleBase(GROUPS);
        realm.setRoleName("cn");
        realm.setRoleSearch("(member={0})");
        realm.setRoleNested(true);
        realm.start();

        List<String> roles = realm.getRoles(directory.getDirContext(),
                new JNDIRealm.User("alice", userDn, null, null, null));

        Assert.assertEquals("(member=cn=dev\\2a," + GROUPS + ")", directory.getLastFilter());
        Assert.assertEquals(Collections.singletonList("dev*"), roles);
    }


    private static JNDIRealm buildRealm(TesterDirectory directory) throws Exception {
        JNDIRealm realm = new JNDIRealm();
        realm.setContainer(new TesterContext());

        Field field = JNDIRealm.class.getDeclaredField("context");
        field.setAccessible(true);
        field.set(realm, directory.getDirContext());

        return realm;
    }


    /**
     * Minimal stand-in for an LDAP directory. Distinguished names are compared
     * ignoring unescaped leading and trailing spaces in values, as they are by
     * an LDAP server. Search filters are limited
     * to a single equality / substring assertion, {@code (attribute=value)},
     * where an unescaped {@code *} is a wildcard.
     */
    private static class TesterDirectory implements InvocationHandler {

        private final List<TesterEntry> entries = new ArrayList<>();
        private final DirContext dirContext;
        private volatile String lastFilter = null;
        private volatile String lastLookup = null;
        private volatile boolean closed = false;

        TesterDirectory() {
            dirContext = (DirContext) Proxy.newProxyInstance(
                    TestJNDIRealmFilterEscape.class.getClassLoader(),
                    new Class<?>[] { DirContext.class }, this);
        }

        DirContext getDirContext() {
            return dirContext;
        }

        String getLastFilter() {
            return lastFilter;
        }

        String getLastLookup() {
            return lastLookup;
        }

        boolean isClosed() {
            return closed;
        }

        void addUser(String dn, String uid, String password) throws NamingException {
            Attributes attributes = new BasicAttributes(true);
            attributes.put("uid", uid);
            attributes.put("userPassword", password);
            entries.add(new TesterEntry(new LdapName(dn), attributes));
        }

        void addGroup(String dn, String cn, String memberAttribute, String member)
                throws NamingException {
            Attributes attributes = new BasicAttributes(true);
            attributes.put("cn", cn);
            attributes.put(memberAttribute, member);
            entries.add(new TesterEntry(new LdapName(dn), attributes));
        }

        @Override
        public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
            switch (method.getName()) {
                case "search":
                    if (args.length == 3 && args[1] instanceof String) {
                        return search(args[0].toString(), (String) args[1]);
                    }
                    break;
                case "getAttributes":
                    if (args.length == 2) {
                        return getAttributes(args[0].toString());
                    }
                    break;
                case "getNameParser":
                    return (NameParser) name -> new LdapName(name);
                case "getNameInNamespace":
                    return "";
                case "getEnvironment":
                    return new Hashtable<>();
                case "addToEnvironment":
                case "removeFromEnvironment":
                    return null;
                case "close":
                    closed = true;
                    return null;
                case "hashCode":
                    return Integer.valueOf(System.identityHashCode(proxy));
                case "equals":
                    return Boolean.valueOf(proxy == args[0]);
                case "toString":
                    return TesterDirectory.class.getSimpleName();
                default:
                    break;
            }
            throw new UnsupportedOperationException(method.toString());
        }

        private Attributes getAttributes(String name) throws NamingException {
            lastLookup = name;
            List<String> dn;
            try {
                dn = canonicalize(name);
            } catch (InvalidNameException e) {
                NameNotFoundException nnfe = new NameNotFoundException(name);
                nnfe.initCause(e);
                throw nnfe;
            }
            for (TesterEntry entry : entries) {
                if (canonicalize(entry.dn.toString()).equals(dn)) {
                    return (Attributes) entry.attributes.clone();
                }
            }
            throw new NameNotFoundException(name);
        }

        /*
         * Returns the canonical form of a distinguished name, one element per
         * RDN. Unescaped leading and trailing spaces in an attribute value are
         * not significant but escaped ones are. LdapName is not used for this
         * comparison since it drops an escaped trailing space.
         */
        private static List<String> canonicalize(String dn) throws InvalidNameException {
            List<String> rdns = new ArrayList<>();
            List<String> avas = new ArrayList<>();
            StringBuilder type = new StringBuilder();
            StringBuilder value = new StringBuilder();
            // One entry per character of value, true if it was escaped
            List<Boolean> escaped = new ArrayList<>();
            boolean inValue = false;
            for (int i = 0; i < dn.length(); i++) {
                char c = dn.charAt(i);
                if (c == '\\') {
                    if (!inValue || i + 1 >= dn.length()) {
                        throw new InvalidNameException(dn);
                    }
                    if (i + 2 < dn.length() && isHex(dn.charAt(i + 1)) && isHex(dn.charAt(i + 2))) {
                        value.append((char) Integer.parseInt(dn.substring(i + 1, i + 3), 16));
                        i += 2;
                    } else {
                        value.append(dn.charAt(i + 1));
                        i++;
                    }
                    escaped.add(Boolean.TRUE);
                } else if (!inValue) {
                    if (c == '=') {
                        inValue = true;
                    } else {
                        type.append(c);
                    }
                } else if (c == ',' || c == '+') {
                    avas.add(toAva(dn, type, value, escaped));
                    if (c == ',') {
                        Collections.sort(avas);
                        rdns.add(String.join("+", avas));
                        avas.clear();
                    }
                    type.setLength(0);
                    value.setLength(0);
                    escaped.clear();
                    inValue = false;
                } else {
                    value.append(c);
                    escaped.add(Boolean.FALSE);
                }
            }
            if (inValue) {
                avas.add(toAva(dn, type, value, escaped));
                Collections.sort(avas);
                rdns.add(String.join("+", avas));
            } else if (dn.trim().length() > 0) {
                throw new InvalidNameException(dn);
            }
            return rdns;
        }

        private static String toAva(String dn, StringBuilder type, StringBuilder value,
                List<Boolean> escaped) throws InvalidNameException {
            String attributeType = type.toString().trim().toLowerCase(Locale.ENGLISH);
            if (attributeType.length() == 0) {
                throw new InvalidNameException(dn);
            }
            int start = 0;
            int end = value.length();
            while (start < end && value.charAt(start) == ' ' && !escaped.get(start).booleanValue()) {
                start++;
            }
            while (end > start && value.charAt(end - 1) == ' ' && !escaped.get(end - 1).booleanValue()) {
                end--;
            }
            return attributeType + "=" + value.substring(start, end).toLowerCase(Locale.ENGLISH);
        }

        private static boolean isHex(char c) {
            return Character.digit(c, 16) != -1;
        }

        private NamingEnumeration<SearchResult> search(String base, String filter)
                throws NamingException {
            lastFilter = filter;
            if (!filter.startsWith("(") || !filter.endsWith(")")) {
                throw new InvalidSearchFilterException(filter);
            }
            String assertion = filter.substring(1, filter.length() - 1);
            int equals = assertion.indexOf('=');
            if (equals < 1) {
                throw new InvalidSearchFilterException(filter);
            }
            String attributeName = assertion.substring(0, equals);
            Pattern value = toPattern(assertion.substring(equals + 1), filter);

            LdapName baseName = new LdapName(base);
            List<SearchResult> results = new ArrayList<>();
            for (TesterEntry entry : entries) {
                if (entry.dn.size() <= baseName.size() || !entry.dn.startsWith(baseName)) {
                    continue;
                }
                Attribute attribute = entry.attributes.get(attributeName);
                if (attribute == null) {
                    continue;
                }
                for (int i = 0; i < attribute.size(); i++) {
                    if (value.matcher(attribute.get(i).toString()).matches()) {
                        // Relative to the search base
                        String relativeName = entry.dn.getSuffix(baseName.size()).toString();
                        results.add(new SearchResult(relativeName, null,
                                (Attributes) entry.attributes.clone()));
                        break;
                    }
                }
            }
            return new TesterNamingEnumeration(results.iterator());
        }

        /*
         * Converts an RFC 4515 assertion value to a regular expression. An
         * unescaped '*' is a wildcard, '\XX' is an escaped character and an
         * unescaped '(' or ')' makes the filter invalid.
         */
        private static Pattern toPattern(String value, String filter)
                throws InvalidSearchFilterException {
            StringBuilder regex = new StringBuilder();
            StringBuilder literal = new StringBuilder();
            for (int i = 0; i < value.length(); i++) {
                char c = value.charAt(i);
                if (c == '*') {
                    regex.append(Pattern.quote(literal.toString()));
                    regex.append(".*");
                    literal.setLength(0);
                } else if (c == '\\') {
                    if (i + 3 > value.length()) {
                        throw new InvalidSearchFilterException(filter);
                    }
                    literal.append((char) Integer.parseInt(value.substring(i + 1, i + 3), 16));
                    i += 2;
                } else if (c == '(' || c == ')') {
                    throw new InvalidSearchFilterException(filter);
                } else {
                    literal.append(c);
                }
            }
            regex.append(Pattern.quote(literal.toString()));
            return Pattern.compile(regex.toString(), Pattern.CASE_INSENSITIVE);
        }
    }


    private static class TesterEntry {

        private final LdapName dn;
        private final Attributes attributes;

        TesterEntry(LdapName dn, Attributes attributes) {
            this.dn = dn;
            this.attributes = attributes;
        }
    }


    private static class TesterNamingEnumeration implements NamingEnumeration<SearchResult> {

        private final Iterator<SearchResult> iterator;

        TesterNamingEnumeration(Iterator<SearchResult> iterator) {
            this.iterator = iterator;
        }

        @Override
        public boolean hasMoreElements() {
            return iterator.hasNext();
        }

        @Override
        public SearchResult nextElement() {
            return iterator.next();
        }

        @Override
        public SearchResult next() {
            return iterator.next();
        }

        @Override
        public boolean hasMore() {
            return iterator.hasNext();
        }

        @Override
        public void close() {
            // NO-OP
        }
    }
}
