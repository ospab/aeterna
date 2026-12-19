/* SPDX-License-Identifier: AGPL-3.0-only */
#include <expat.h>
#include <stdio.h>
#include <string.h>

struct elements {
    unsigned starts;
    unsigned ends;
};

static void XMLCALL start_element(void *data, const XML_Char *name,
                                  const XML_Char **attributes)
{
    struct elements *elements = data;

    if (strcmp(name, "root") == 0 && attributes[0] != NULL &&
        strcmp(attributes[0], "id") == 0 && strcmp(attributes[1], "1") == 0)
        ++elements->starts;
}

static void XMLCALL end_element(void *data, const XML_Char *name)
{
    struct elements *elements = data;

    if (strcmp(name, "root") == 0)
        ++elements->ends;
}

int main(void)
{
    static const char good[] = "<root id='1'><child/></root>";
    static const char bad[] = "<root><child></root>";
    struct elements elements = {0, 0};
    XML_Parser parser = XML_ParserCreate(NULL);

    if (parser == NULL) {
        fputs("expat-smoke: parser allocation failed\n", stderr);
        return 1;
    }

    XML_SetUserData(parser, &elements);
    XML_SetElementHandler(parser, start_element, end_element);
    enum XML_Status status = XML_Parse(parser, good, sizeof(good) - 1, XML_TRUE);
    if (status != XML_STATUS_OK || elements.starts != 1 || elements.ends != 1) {
        fprintf(stderr, "expat-smoke: valid XML check failed (error %d, start %u, end %u)\n",
                XML_GetErrorCode(parser), elements.starts, elements.ends);
        XML_ParserFree(parser);
        return 1;
    }
    puts("expat-smoke: valid XML accepted; root callbacks verified");

    if (!XML_ParserReset(parser, NULL)) {
        fputs("expat-smoke: parser reset failed\n", stderr);
        XML_ParserFree(parser);
        return 1;
    }
    status = XML_Parse(parser, bad, sizeof(bad) - 1, XML_TRUE);
    enum XML_Error error = XML_GetErrorCode(parser);
    XML_ParserFree(parser);
    if (status != XML_STATUS_ERROR || error != XML_ERROR_TAG_MISMATCH) {
        fprintf(stderr, "expat-smoke: expected tag mismatch (status %d, error %d)\n",
                status, error);
        return 1;
    }
    puts("expat-smoke: malformed XML rejected (XML_ERROR_TAG_MISMATCH)");
    printf("expat-smoke: PASS (%s)\n", XML_ExpatVersion());
    return 0;
}
