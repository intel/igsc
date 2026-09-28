/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (C) 2026 Intel Corporation
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include "test_strdup.h"

#include <metee.h>

#include "igsc_system.h"
#include "igsc_lib.h"
#include "igsc_heci.h"
#include "igsc_internal.h"
#include "dev_info_mock.c"

typedef void (*response_generator_f)(struct gsc_fwu_heci_status_resp *);

#ifndef assert_uint_equal
    #define assert_uint_equal assert_int_equal
#endif /* assert_uint_equal */


int driver_working_buffer_alloc(struct igsc_lib_ctx *lib_ctx);
void driver_working_buffer_free(struct igsc_lib_ctx *lib_ctx);
int gsc_driver_init(struct igsc_lib_ctx *lib_ctx, const GUID *guid)
{
    int status;

    (void)guid;

    lib_ctx->driver_handle.maxMsgLen = 2048;
    lib_ctx->driver_handle.protcolVer = 1;

    status = driver_working_buffer_alloc(lib_ctx);
    if (status != IGSC_SUCCESS)
    {
        return status;
    }

    lib_ctx->driver_init_called = true;

    return status;
}

void gsc_driver_deinit(struct igsc_lib_ctx *lib_ctx)
{
    if (!lib_ctx->driver_init_called)
    {
        return;
    }

    driver_working_buffer_free(lib_ctx);

    lib_ctx->driver_init_called = false;
}

static int group_setup(void **state)
{
    struct igsc_device_handle *handle;

    *state = malloc(sizeof(*handle));
    if (*state == NULL)
    {
        return -1;
    }

    handle = *state;

    igsc_device_init_by_device(handle, "/dev/mei0");

    return 0;
}

static int group_teardown(void **state)
{
    struct igsc_device_handle *handle = *state;

    igsc_device_close(handle);

    free(*state);
    return 0;
}

#define FW_RESPONSE_SIZE \
    (sizeof(struct gsc_fwu_heci_status_resp))

#define FW_STATUS 1
#define FW_FLAGS 2

static int create_response(struct gsc_fwu_heci_status_req  *req,
                           struct gsc_fwu_heci_status_resp *resp)
{
    resp->response.header = req->header;
    resp->response.header.is_response = 1;
    resp->response.status = GSC_FWU_STATUS_SUCCESS;
    resp->response.reserved = 0;
    resp->partition = req->partition;

    resp->status = FW_STATUS;
    resp->flags = FW_FLAGS;
    resp->reserved = 0;

    return IGSC_SUCCESS;
}

int gsc_tee_command(struct igsc_lib_ctx *lib_ctx,
                    void *req_buf, size_t request_len,
                    void *resp_buf, size_t buf_size,
                    size_t *response_len)
{

    int ret;
    response_generator_f update_resp = mock_type(response_generator_f);
    int status = mock_type(int);
    int resp_len = mock_type(int);

    struct gsc_fwu_heci_status_req *req = req_buf;
    struct gsc_fwu_heci_status_resp resp;

    ret = create_response(req, &resp);
    update_resp(&resp);

    if (ret != IGSC_SUCCESS)
    {
        return -1;
    }

    memcpy(resp_buf, &resp, sizeof(resp));

    *response_len = resp_len;

    return status;
}

void good_response(struct gsc_fwu_heci_status_resp *resp)
{
    (void)resp;
}

void bad_size(struct gsc_fwu_heci_status_resp *resp)
{
    resp->response.status = GSC_FWU_STATUS_SIZE_ERROR;
}

void bad_command_id(struct gsc_fwu_heci_status_resp *resp)
{
    resp->response.header.command_id = 0;
}

void bad_is_response(struct gsc_fwu_heci_status_resp *resp)
{
    resp->response.header.is_response = 0;
}

void bad_reserved(struct gsc_fwu_heci_status_resp *resp)
{
    resp->response.reserved = 1;
}

void bad_reserved_main(struct gsc_fwu_heci_status_resp *resp)
{
    resp->reserved = 1;
}

void bad_status(struct gsc_fwu_heci_status_resp *resp)
{
    resp->response.status = GSC_FWU_STATUS_FAILURE;
}

void bad_heci_message(struct gsc_fwu_heci_status_resp *resp)
{
    resp->response.status = GSC_FWU_STATUS_INVALID_COMMAND;
}

void bad_command_param(struct gsc_fwu_heci_status_resp *resp)
{
    resp->response.status = GSC_FWU_STATUS_INVALID_PARAMS;
}

void bad_partition(struct gsc_fwu_heci_status_resp *resp)
{
    if (resp->partition == GSC_FWU_HECI_PAYLOAD_TYPE_GFX_FW)
    {
        resp->partition = GSC_FWU_HECI_PAYLOAD_TYPE_OPROM_DATA;
    }
    else if (resp->partition == GSC_FWU_HECI_PAYLOAD_TYPE_OPROM_DATA ||
             resp->partition == GSC_FWU_HECI_PAYLOAD_TYPE_OPROM_CODE )
    {
        resp->partition = GSC_FWU_HECI_PAYLOAD_TYPE_GFX_FW;
    }
}

static void test_fw_update_status_good(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    uint32_t fw_status;
    uint32_t fw_flags;

    will_return(gsc_tee_command, &good_response);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, FW_RESPONSE_SIZE);

    ret = igsc_device_fw_update_status(handle, &fw_status, &fw_flags);

    assert_uint_equal(ret, IGSC_SUCCESS);
    assert_uint_equal(fw_status, FW_STATUS);
    assert_uint_equal(fw_flags, FW_FLAGS);
}

static void test_fw_update_status_null_handle(void **state)
{
    int ret;

    struct igsc_device_handle *handle = NULL;
    uint32_t fw_status;
    uint32_t fw_flags;

    ret = igsc_device_fw_update_status(handle, &fw_status, &fw_flags);

    assert_uint_equal(ret, IGSC_ERROR_INVALID_PARAMETER);
}

static void test_fw_update_status_null_fw_status(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    uint32_t fw_flags;

    ret = igsc_device_fw_update_status(handle, NULL, &fw_flags);

    assert_uint_equal(ret, IGSC_ERROR_INVALID_PARAMETER);
}

static void test_fw_update_status_null_fw_flags(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    uint32_t fw_status;

    ret = igsc_device_fw_update_status(handle, &fw_status, NULL);;

    assert_uint_equal(ret, IGSC_ERROR_INVALID_PARAMETER);
}

static void test_fw_update_status_null_ctx(void **state)
{
    int ret;

    struct igsc_device_handle *handle = malloc(sizeof(struct igsc_device_handle));
    uint32_t fw_status;
    uint32_t fw_flags;

    handle->ctx = NULL;

    ret = igsc_device_fw_update_status(handle, &fw_status, &fw_flags);
    free(handle);

    assert_uint_equal(ret, IGSC_ERROR_INVALID_PARAMETER);
}

static void test_fw_update_status_bad_response_size(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    uint32_t fw_status;
    uint32_t fw_flags;

    will_return(gsc_tee_command, &bad_size);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, FW_RESPONSE_SIZE);

    ret = igsc_device_fw_update_status(handle, &fw_status, &fw_flags);

    assert_uint_equal(ret, IGSC_ERROR_PROTOCOL);
}

static void test_fw_update_status_bad_command_id(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    uint32_t fw_status;
    uint32_t fw_flags;

    will_return(gsc_tee_command, &bad_command_id);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, FW_RESPONSE_SIZE);

    ret = igsc_device_fw_update_status(handle, &fw_status, &fw_flags);

    assert_uint_equal(ret, IGSC_ERROR_PROTOCOL);
}


static void test_fw_update_status_bad_response_is_response(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    uint32_t fw_status;
    uint32_t fw_flags;

    will_return(gsc_tee_command, &bad_is_response);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, FW_RESPONSE_SIZE);

    ret = igsc_device_fw_update_status(handle, &fw_status, &fw_flags);

    assert_uint_equal(ret, IGSC_ERROR_PROTOCOL);
}

static void test_fw_update_status_bad_reserved(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    uint32_t fw_status;
    uint32_t fw_flags;

    will_return(gsc_tee_command, &bad_reserved);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, FW_RESPONSE_SIZE);

    ret = igsc_device_fw_update_status(handle, &fw_status, &fw_flags);

    assert_uint_equal(ret, IGSC_ERROR_PROTOCOL);
}

static void test_fw_update_status_bad_reserved_main(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    uint32_t fw_status;
    uint32_t fw_flags;

    will_return(gsc_tee_command, &bad_reserved_main);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, FW_RESPONSE_SIZE);

    ret = igsc_device_fw_update_status(handle, &fw_status, &fw_flags);

    assert_uint_equal(ret, IGSC_ERROR_PROTOCOL);
}

static void test_fw_update_status_bad_partition(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    uint32_t fw_status;
    uint32_t fw_flags;

    will_return(gsc_tee_command, &bad_partition);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, FW_RESPONSE_SIZE);

    ret = igsc_device_fw_update_status(handle, &fw_status, &fw_flags);

    assert_uint_equal(ret, IGSC_ERROR_PROTOCOL);
}

static void test_fw_update_status_bad_status(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    uint32_t fw_status;
    uint32_t fw_flags;

    will_return(gsc_tee_command, &bad_status);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, FW_RESPONSE_SIZE);

    ret = igsc_device_fw_update_status(handle, &fw_status, &fw_flags);

    assert_uint_equal(ret, IGSC_ERROR_PROTOCOL);
}

static void test_fw_update_status_bad_response_length(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    uint32_t fw_status;
    uint32_t fw_flags;

    will_return(gsc_tee_command, &good_response);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, sizeof(struct gsc_fwu_heci_status_resp) - 1);

    ret = igsc_device_fw_update_status(handle, &fw_status, &fw_flags);

    assert_uint_equal(ret, IGSC_ERROR_PROTOCOL);
}

static void test_fw_update_status_bad_heci_message(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    uint32_t fw_status;
    uint32_t fw_flags;

    will_return(gsc_tee_command, &bad_heci_message);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, FW_RESPONSE_SIZE);

    ret = igsc_device_fw_update_status(handle, &fw_status, &fw_flags);

    assert_uint_equal(ret, IGSC_ERROR_PROTOCOL);
}

static void test_fw_update_status_bad_command_param(void **state)
{
    int ret;

    struct igsc_device_handle *handle = *state;
    uint32_t fw_status;
    uint32_t fw_flags;

    will_return(gsc_tee_command, &bad_command_param);
    will_return(gsc_tee_command, IGSC_SUCCESS);
    will_return(gsc_tee_command, FW_RESPONSE_SIZE);

    ret = igsc_device_fw_update_status(handle, &fw_status, &fw_flags);

    assert_uint_equal(ret, IGSC_ERROR_PROTOCOL);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_fw_update_status_good),
        cmocka_unit_test(test_fw_update_status_null_handle),
        cmocka_unit_test(test_fw_update_status_null_fw_status),
        cmocka_unit_test(test_fw_update_status_null_fw_flags),
        cmocka_unit_test(test_fw_update_status_null_ctx),
        cmocka_unit_test(test_fw_update_status_bad_response_size),
        cmocka_unit_test(test_fw_update_status_bad_command_id),
        cmocka_unit_test(test_fw_update_status_bad_response_is_response),
        cmocka_unit_test(test_fw_update_status_bad_reserved),
        cmocka_unit_test(test_fw_update_status_bad_reserved_main),
        cmocka_unit_test(test_fw_update_status_bad_partition),
        cmocka_unit_test(test_fw_update_status_bad_response_length),
        cmocka_unit_test(test_fw_update_status_bad_status),
        cmocka_unit_test(test_fw_update_status_bad_heci_message),
        cmocka_unit_test(test_fw_update_status_bad_command_param),
    };

    return cmocka_run_group_tests(tests, group_setup, group_teardown);
}
